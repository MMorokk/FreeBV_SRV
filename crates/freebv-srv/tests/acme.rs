//! Let's Encrypt (`[tls.acme]`) against Pebble, Let's Encrypt's test ACME
//! server: the server orders a certificate over TLS-ALPN-01 on its own HTTPS
//! port, serves it, and reuses the saved one after a restart.
//!
//! Set `FREEBV_TEST_PEBBLE` to the pebble binary to run it
//! (`FREEBV_REQUIRE_PEBBLE=1` makes a missing binary a failure, for CI).

#![allow(clippy::unwrap_used)]

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use freebv_srv::app::router;
use freebv_srv::config::{AcmeConfig, TlsConfig};
use freebv_srv::tls::AcmeEvent;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn pebble_bin() -> Option<PathBuf> {
    match std::env::var_os("FREEBV_TEST_PEBBLE") {
        Some(p) => Some(PathBuf::from(p)),
        None => {
            assert!(
                std::env::var_os("FREEBV_REQUIRE_PEBBLE").is_none(),
                "FREEBV_REQUIRE_PEBBLE is set but FREEBV_TEST_PEBBLE is not"
            );
            eprintln!("skipping: set FREEBV_TEST_PEBBLE to the pebble binary");
            None
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Pebble {
    child: Child,
}

impl Drop for Pebble {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts Pebble with its own CA for its HTTPS API, validating TLS-ALPN-01
/// on `tls_port`. Returns it with the directory URL, management address and
/// the CA file for the API.
fn start_pebble(bin: &Path, work: &Path, tls_port: u16) -> (Pebble, String, SocketAddr, PathBuf) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test API CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    let ca_file = work.join("api-ca.pem");
    std::fs::write(&ca_file, ca.pem()).unwrap();
    std::fs::write(work.join("api-cert.pem"), leaf.pem()).unwrap();
    std::fs::write(work.join("api-key.pem"), leaf_key.serialize_pem()).unwrap();

    let (api, mgmt) = (free_port(), free_port());
    let conf = serde_json::json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{api}"),
        "managementListenAddress": format!("127.0.0.1:{mgmt}"),
        "certificate": work.join("api-cert.pem"),
        "privateKey": work.join("api-key.pem"),
        "httpPort": free_port(),
        "tlsPort": tls_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
    }});
    std::fs::write(work.join("pebble.json"), conf.to_string()).unwrap();
    let child = Command::new(bin)
        .arg("-config")
        .arg(work.join("pebble.json"))
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let p = Pebble { child };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", api)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (
        p,
        format!("https://127.0.0.1:{api}/dir"),
        SocketAddr::from(([127, 0, 0, 1], mgmt)),
        ca_file,
    )
}

/// One HTTP/1.1 GET over TLS; returns status line + body.
async fn get(
    roots: rustls::RootCertStore,
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> std::io::Result<(String, Vec<CertificateDer<'static>>)> {
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
        .await?;
    let chain = s
        .get_ref()
        .1
        .peer_certificates()
        .unwrap_or_default()
        .to_vec();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    Ok((String::from_utf8_lossy(&out).into_owned(), chain))
}

fn roots_from_pem(pem: &[u8]) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem) {
        roots.add(c.unwrap()).unwrap();
    }
    roots
}

/// Starts the real listener with `[tls.acme]` and waits for the first
/// certificate event.
async fn start_server(
    listener: tokio::net::TcpListener,
    data: &Path,
    acme: AcmeConfig,
) -> (AcmeEvent, tokio::sync::oneshot::Sender<()>, common::T) {
    let cfg = TlsConfig {
        acme: Some(acme),
        ..TlsConfig::default()
    };
    let mut tls = freebv_srv::tls::load(&cfg, data).unwrap();
    assert!(tls.fingerprint.is_empty() && !tls.self_signed);
    let acme = tls.acme.take().unwrap();
    let (etx, mut erx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(freebv_srv::tls::run_acme(acme, move |e| {
        let _ = etx.send(e);
    }));
    let t = common::T::new();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(freebv_srv::serve::serve(
        listener,
        tls.config,
        router(t.state.clone()),
        async {
            let _ = rx.await;
        },
    ));
    let ev = tokio::time::timeout(Duration::from_secs(90), erx.recv())
        .await
        .expect("no certificate event within 90 s")
        .unwrap();
    (ev, tx, t)
}

#[tokio::test(flavor = "multi_thread")]
async fn gets_serves_and_reuses_a_certificate() {
    let Some(bin) = pebble_bin() else { return };
    let work = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (pebble, directory, mgmt, api_ca) = start_pebble(&bin, work.path(), addr.port());
    let acme = AcmeConfig {
        domains: vec!["localhost".into()],
        email: Some("admin@example.org".into()),
        staging: false,
        directory: Some(directory),
        ca: Some(api_ca.clone()),
    };

    let (ev, stop, _t) = start_server(listener, data.path(), acme.clone()).await;
    assert_eq!(ev, AcmeEvent::Issued);

    // Pebble's root, from its management API.
    let api_roots = roots_from_pem(&std::fs::read(&api_ca).unwrap());
    let (root_pem, _) = get(api_roots, mgmt, "127.0.0.1", "/roots/0").await.unwrap();
    let root_pem = root_pem
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap();
    let roots = roots_from_pem(root_pem.as_bytes());

    // The server now serves a certificate a normal client trusts.
    let (out, chain) = get(roots.clone(), addr, "localhost", "/api/v1/info")
        .await
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(chain.len() >= 2, "leaf and intermediate are sent");
    let issued = chain[0].clone();

    // An ACME challenge connection never reaches HTTP.
    {
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let tcp = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut s) = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
        {
            let _ = s
                .write_all(b"GET /api/v1/info HTTP/1.1\r\nhost: localhost\r\n\r\n")
                .await;
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            assert!(out.is_empty(), "challenge connection got HTTP");
        }
    }

    // Restart: the saved certificate is used, no new order.
    let _ = stop.send(());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let (ev, stop, _t) = start_server(listener, data.path(), acme).await;
    assert_eq!(ev, AcmeEvent::LoadedSaved);
    let (out, chain) = get(roots, addr, "localhost", "/api/v1/info").await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert_eq!(chain[0], issued);
    let _ = stop.send(());

    // The account key and certificate are kept private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(data.path().join("tls/acme"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o077, 0, "tls/acme is {m:o}");
    }
    drop(pebble);
}

#[test]
fn bad_settings_are_refused() {
    let data = tempfile::tempdir().unwrap();
    let load = |acme: AcmeConfig, cert: bool| {
        let cfg = TlsConfig {
            acme: Some(acme),
            cert: cert.then(|| "c.pem".into()),
            key: cert.then(|| "k.pem".into()),
            ..TlsConfig::default()
        };
        freebv_srv::tls::load(&cfg, data.path())
            .err()
            .map(|e| e.to_string())
    };
    let ok = AcmeConfig {
        domains: vec!["example.org".into()],
        ..AcmeConfig::default()
    };
    assert!(load(ok.clone(), false).is_none());
    assert!(load(ok.clone(), true).unwrap().contains("not both"));
    for d in ["", "1.2.3.4", "a b.org", "x/y"] {
        let a = AcmeConfig {
            domains: vec![d.into()],
            ..ok.clone()
        };
        assert!(load(a, false).is_some(), "{d:?}");
    }
    assert!(load(AcmeConfig::default(), false).is_some());
    let a = AcmeConfig {
        directory: Some("http://acme.example/dir".into()),
        ..ok.clone()
    };
    assert!(load(a, false).unwrap().contains("https"));
    let a = AcmeConfig {
        email: Some("nope".into()),
        ..ok
    };
    assert!(load(a, false).is_some());
}

/// Accepts any certificate: only for poking at the challenge ALPN.
#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
