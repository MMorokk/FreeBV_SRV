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
}
