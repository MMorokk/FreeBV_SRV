//! TLS: the operator's certificate, or a self-signed one made on first start.
//!
//! FreeBV pins a self-signed server's certificate on first connect (like
//! SSH), so the fingerprint printed here is what users compare.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};

use crate::config::TlsConfig;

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
    pub fingerprint: String,
    pub self_signed: bool,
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
    })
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
