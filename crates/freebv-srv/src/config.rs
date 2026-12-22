//! Server configuration file (`freebv-srv.toml`).
//!
//! Only what is needed before the server can start lives here: where to
//! listen, where data goes, TLS and storage. Everything else is a setting in
//! the database that admins change from FreeBV.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::storage::StorageConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address and port for HTTPS.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Database, TLS files and (by default) blobs.
    #[serde(default = "default_data")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub tls: TlsConfig,
    /// Defaults to `<data_dir>/blobs` on local disk.
    #[serde(default)]
    pub storage: Option<StorageConfig>,
    /// Announce the server on the local network so FreeBV lists it under
    /// "On this network". Off for servers that only listen on localhost.
    #[serde(default = "yes")]
    pub lan_discovery: bool,
    /// Most connections one address (or IPv6 network) may hold at once; 0
    /// for no limit. This computer and local networks are not counted, so
    /// a reverse proxy there is fine.
    #[serde(default = "default_connections")]
    pub connections_per_address: usize,
}

/// Creates the data folder, closed to other accounts on the computer. One
/// that exists keeps its mode.
pub fn make_data_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

/// Makes `file` (created if missing) readable by this account only.
pub(crate) fn keep_private(file: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(file)?;
        let mode = f.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            // Another owner may have set it up on purpose; keep going.
            if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!("{} is readable by others: {e}", file.display());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

fn default_connections() -> usize {
    256
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain. With `key`, used instead of a self-signed
    /// certificate.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Extra host names and IP addresses for the self-signed certificate.
    #[serde(default)]
    pub names: Vec<String>,
    /// Get and renew a certificate from Let's Encrypt automatically.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
}

/// `[tls.acme]`: a free, automatically renewed certificate. The server must
/// be reachable from the internet on port 443 under every name in
/// `domains` (TLS-ALPN-01 validation, no plain-HTTP port needed).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    /// For Let's Encrypt's expiry warnings. Optional.
    #[serde(default)]
    pub email: Option<String>,
    /// Use Let's Encrypt's staging service, for trying out a setup without
    /// hitting rate limits. Its certificates are not trusted by FreeBV.
    #[serde(default)]
    pub staging: bool,
    /// Another ACME directory URL instead of Let's Encrypt.
    #[serde(default)]
    pub directory: Option<String>,
    /// PEM file of the CA that signs `directory`'s own HTTPS certificate,
    /// for a private ACME server. Not needed for Let's Encrypt.
    #[serde(default)]
    pub ca: Option<PathBuf>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8443))
}

fn default_data() -> PathBuf {
    PathBuf::from("data")
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            data_dir: default_data(),
            tls: TlsConfig::default(),
            storage: None,
            lan_discovery: true,
            connections_per_address: default_connections(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("can't read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("{0}: {1}")]
    Parse(PathBuf, toml::de::Error),
}

impl Config {
    /// Reads a config file; a missing file gives the defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| ConfigError::Parse(path.to_owned(), e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(ConfigError::Read(path.to_owned(), e)),
        }
    }

    pub fn storage(&self) -> StorageConfig {
        self.storage
            .clone()
            .unwrap_or_else(|| StorageConfig::Local {
                path: self.data_dir.join("blobs"),
            })
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("freebv-srv.db")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.data_dir.join("tmp")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_s3_and_rejects_typos() {
        let c: Config = toml::from_str(
            r#"
            listen = "127.0.0.1:9443"
            [storage]
            kind = "s3"
            endpoint = "https://fsn1.your-objectstorage.com"
            bucket = "boards"
            region = "fsn1"
            access_key_id = "k"
            secret_access_key = "s"
            "#,
        )
        .unwrap();
        assert!(matches!(c.storage(), StorageConfig::S3 { .. }));
        assert!(toml::from_str::<Config>("lisen = \"x\"").is_err());
    }

    /// Every `toml` example in docs/ is a valid config file.
    #[test]
    fn docs_examples_parse() {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let mut n = 0;
        for e in std::fs::read_dir(&docs).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_none_or(|x| x != "md") {
                continue;
            }
            // Windows checkouts may have CRLF line ends.
            let text = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
            for block in text.split("```toml\n").skip(1) {
                let body = block.split("```").next().unwrap();
                if let Err(e) = toml::from_str::<Config>(body) {
                    panic!("{}: {e}\n{body}", p.display());
                }
                n += 1;
            }
        }
        assert!(n >= 5, "found only {n} examples");
    }
}
