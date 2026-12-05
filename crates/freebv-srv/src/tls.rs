//! TLS: the operator's certificate, a free Let's Encrypt one fetched and
//! renewed by the server itself, or a self-signed one made on first start.
//!
//! FreeBV pins a self-signed server's certificate on first connect (like
//! SSH), so the fingerprint printed here is what users compare.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};

use futures::StreamExt;
use rustls_acme::caches::DirCache;
use rustls_acme::AcmeState;

use crate::config::{AcmeConfig, TlsConfig};

/// The ALPN protocol of a TLS-ALPN-01 check (RFC 8737). A connection that
/// negotiates it is only a certificate check and gets no HTTP.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("TLS file {0}: {1}")]
    File(PathBuf, String),
    #[error("making a self-signed certificate: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("TLS setup: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// The TLS setup and the SHA-256 fingerprint of the leaf certificate.
pub struct Tls {
    pub config: Arc<ServerConfig>,
    /// Empty with Let's Encrypt: the certificate changes on every renewal,
    /// and clients check it against the system's trusted CAs instead.
    pub fingerprint: String,
    pub self_signed: bool,
    /// With `[tls.acme]`: gets and renews the certificate. Run it with
    /// [`run_acme`] for as long as the server runs.
    pub acme: Option<Acme>,
}

/// Certificate ordering and renewal for `[tls.acme]`.
pub struct Acme {
    state: AcmeState<std::io::Error>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Acme")
    }
}

/// One step of getting a certificate, for logs and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeEvent {
    /// A certificate saved earlier is in use.
    LoadedSaved,
    /// A new certificate was issued and is in use.
    Issued,
    /// Something failed; it is retried with a growing delay.
    Failed(String),
}

/// SHA-256 of a certificate, as `AB:CD:…`.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    Sha256::digest(cert.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn load(cfg: &TlsConfig, data_dir: &Path) -> Result<Tls, TlsError> {
    if let Some(acme) = &cfg.acme {
        if cfg.cert.is_some() || cfg.key.is_some() {
            return Err(TlsError::File(
                PathBuf::from("tls"),
                "set either [tls.acme] or cert and key, not both".into(),
            ));
        }
        return load_acme(acme, data_dir);
    }
    let (cert, key, self_signed) = match (&cfg.cert, &cfg.key) {
        (Some(c), Some(k)) => (c.clone(), k.clone(), false),
        (None, None) => {
            let dir = data_dir.join("tls");
            let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
            if !c.exists() || !k.exists() {
                generate(&dir, &c, &k, &cfg.names)?;
            }
            (c, k, true)
        }
        _ => {
            return Err(TlsError::File(
                PathBuf::from("tls"),
                "set both cert and key, or neither for a self-signed certificate".into(),
            ))
        }
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert)
        .and_then(|it| it.collect::<Result<_, _>>())
        .map_err(|e| TlsError::File(cert.clone(), e.to_string()))?;
    let first = chain
        .first()
        .ok_or_else(|| TlsError::File(cert.clone(), "no certificate".into()))?;
    let fp = fingerprint(first);
    let key = PrivateKeyDer::from_pem_file(&key)
        .map_err(|e| TlsError::File(key.clone(), e.to_string()))?;
    let mut sc = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Tls {
        config: Arc::new(sc),
        fingerprint: fp,
        self_signed,
        acme: None,
    })
}

fn load_acme(cfg: &AcmeConfig, data_dir: &Path) -> Result<Tls, TlsError> {
    let bad = |m: String| TlsError::File(PathBuf::from("tls.acme"), m);
    if cfg.domains.is_empty() {
        return Err(bad("list at least one domain".into()));
    }
    for d in &cfg.domains {
        let ok = !d.is_empty()
            && d.len() <= 253
            && d.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            && d.parse::<std::net::IpAddr>().is_err();
        if !ok {
            return Err(bad(format!("{d:?} is not a domain name")));
        }
    }
    let mut ac = match &cfg.ca {
        None => rustls_acme::AcmeConfig::new(&cfg.domains),
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(ca)
                .map_err(|e| TlsError::File(ca.clone(), e.to_string()))?
            {
                let c = c.map_err(|e| TlsError::File(ca.clone(), e.to_string()))?;
                roots.add(c)?;
            }
            let client = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            rustls_acme::AcmeConfig::new_with_client_config(&cfg.domains, Arc::new(client))
        }
    };
    ac = match &cfg.directory {
        Some(url) => {
            if !url.starts_with("https://") {
                return Err(bad("directory must be an https:// URL".into()));
            }
            ac.directory(url)
        }
        None => ac.directory_lets_encrypt(!cfg.staging),
    };
    if let Some(email) = &cfg.email {
        if !email.contains('@') || email.contains(char::is_whitespace) {
            return Err(bad(format!("{email:?} is not an email address")));
        }
        ac = ac.contact_push(format!("mailto:{email}"));
    }
    let dir = data_dir.join("tls").join("acme");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let state = ac.cache(DirCache::new(dir)).state();
    let mut sc = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_cert_resolver(state.resolver());
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
    Ok(Tls {
        config: Arc::new(sc),
        fingerprint: String::new(),
        self_signed: false,
        acme: Some(Acme { state }),
    })
}

/// Gets the certificate, then renews it before it expires, forever. Each
/// step is logged and passed to `on_event`.
pub async fn run_acme(acme: Acme, mut on_event: impl FnMut(AcmeEvent)) {
    let mut state = acme.state;
    while let Some(ev) = state.next().await {
        let ev = match ev {
            Ok(rustls_acme::EventOk::DeployedCachedCert) => {
                tracing::info!("Let's Encrypt: using the saved certificate");
                AcmeEvent::LoadedSaved
            }
            Ok(rustls_acme::EventOk::DeployedNewCert) => {
                tracing::info!("Let's Encrypt: new certificate in use");
                AcmeEvent::Issued
            }
            Ok(other) => {
                tracing::debug!("Let's Encrypt: {other:?}");
                continue;
            }
            Err(e) => {
                tracing::error!("Let's Encrypt: {e}");
                AcmeEvent::Failed(e.to_string())
            }
        };
        on_event(ev);
    }
}

fn generate(dir: &Path, cert: &Path, key: &Path, extra: &[String]) -> Result<(), TlsError> {
    std::fs::create_dir_all(dir)?;
    let mut names = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    names.extend(extra.iter().cloned());
    let ck = rcgen::generate_simple_self_signed(names)?;
    write_private(key, ck.signing_key.serialize_pem().as_bytes())?;
    std::fs::write(cert, ck.cert.pem())?;
    Ok(())
}

/// Writes a file only the owner can read (on Unix).
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(path)?, data)
}
