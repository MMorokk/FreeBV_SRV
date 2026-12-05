//! The real listener: HTTPS only, TLS 1.3 only, self-signed certificate made
//! on first start and kept across restarts.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use freebv_srv::app::router;
use freebv_srv::config::TlsConfig;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn start() -> (
    std::net::SocketAddr,
    tempfile::TempDir,
    String,
    tokio::sync::oneshot::Sender<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let tls = freebv_srv::tls::load(&TlsConfig::default(), dir.path()).unwrap();
    assert!(tls.self_signed);
    let t = common::T::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(freebv_srv::serve::serve(
        listener,
        tls.config,
        router(t.state.clone()),
        async {
            let _ = rx.await;
        },
    ));
    (addr, dir, tls.fingerprint, tx)
}

fn client(
    dir: &std::path::Path,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> tokio_rustls::TlsConnector {
    let cert = CertificateDer::from_pem_file(dir.join("tls/cert.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let cfg = rustls::ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn serves_https_and_nothing_else() {
    let (addr, dir, fp, stop) = start().await;
    assert_eq!(fp.len(), 32 * 3 - 1);

    // HTTPS works.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut s = client(dir.path(), &[&rustls::version::TLS13])
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    s.write_all(b"GET /api/v1/info HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap_or_default();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("\"needs_setup\":true"));

    // TLS 1.2 is refused.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let r = client(dir.path(), &[&rustls::version::TLS12])
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(r.is_err());

    // Plain HTTP gets no HTTP answer.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /api/v1/info HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ =
        tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
    assert!(!String::from_utf8_lossy(&buf).contains("200"));
    let _ = stop.send(());

    // The certificate is kept: same fingerprint on the next start.
    let again = freebv_srv::tls::load(&TlsConfig::default(), dir.path()).unwrap();
    assert_eq!(again.fingerprint, fp);
}
