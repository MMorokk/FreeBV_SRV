//! Where the server keeps files, and moving them somewhere else from the
//! admin panel (`admin.storage`).
//!
//! - `GET /api/v1/admin/storage`: [`StorageStatus`].
//! - `POST /api/v1/admin/storage/test` with a [`StorageTarget`]: writes,
//!   reads back and deletes a small test file there.
//! - `POST /api/v1/admin/storage/move` with a [`StorageTarget`]: copies
//!   every file there in the background, checks each copy, then switches
//!   the server to it. The old copies are left in place.
//! - `POST /api/v1/admin/storage/cancel`: stops a move; the server keeps
//!   using the old place.

use serde::{Deserialize, Serialize};

/// A place to move files to.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageTarget {
    /// A folder inside the server's data folder, by name (letters, digits,
    /// `-`, `_`; for example `blobs` or `blobs-2027`).
    Local { folder: String },
    /// An S3-compatible bucket.
    S3 {
        #[serde(default)]
        endpoint: String,
        bucket: String,
        #[serde(default)]
        region: String,
        access_key_id: String,
        secret_access_key: String,
        /// Plain http, only for a bucket on the server's own network.
        #[serde(default)]
        allow_http: bool,
        #[serde(default)]
        virtual_hosted_style: bool,
    },
}

impl std::fmt::Debug for StorageTarget {
    // Hand-written so the secret key never reaches a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local { folder } => f.debug_struct("Local").field("folder", folder).finish(),
            Self::S3 {
                endpoint, bucket, ..
            } => f
                .debug_struct("S3")
                .field("endpoint", endpoint)
                .field("bucket", bucket)
                .finish_non_exhaustive(),
        }
    }
}

impl StorageTarget {
    /// Checks the fields that can be checked without a network.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Local { folder } => {
                let ok = !folder.is_empty()
                    && folder.len() <= 64
                    && folder
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && !matches!(folder.as_str(), "tmp" | "tls" | "index");
                if ok {
                    Ok(())
                } else {
                    Err("the folder name may only use letters, digits, - and _")
                }
            }
            Self::S3 {
                endpoint,
                bucket,
                access_key_id,
                secret_access_key,
                allow_http,
                ..
            } => {
                if bucket.trim().is_empty() {
                    return Err("enter the bucket name");
                }
                if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
                    return Err("enter the access key id and secret");
                }
                if !endpoint.is_empty()
                    && !endpoint.starts_with("https://")
                    && !(*allow_http && endpoint.starts_with("http://"))
                {
                    return Err("the endpoint must start with https://");
                }
                Ok(())
            }
        }
    }
}

/// A storage place as anyone may see it: no keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageInfo {
    /// `local` or `s3`.
    pub kind: String,
    /// A folder on the server, or `endpoint/bucket`.
    pub location: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveState {
    Copying,
    Done,
    Failed,
    Cancelled,
}

/// The latest move since the server started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMove {
    pub target: StorageInfo,
    pub state: MoveState,
    /// Files to copy and copied so far.
    pub total: u64,
    pub copied: u64,
    pub bytes_copied: u64,
    pub started: i64,
    #[serde(default)]
    pub finished: Option<i64>,
    /// Why it failed.
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStatus {
    pub current: StorageInfo,
    /// The place was chosen in the admin panel (and overrides the config
    /// file), not in the config file.
    pub chosen_in_app: bool,
    /// Files and the bytes they take in storage.
    pub blobs: u64,
    pub stored_bytes: u64,
    #[serde(default)]
    pub last_move: Option<StorageMove>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_folders_stay_inside_the_data_folder() {
        for bad in [
            "", "../etc", "a/b", "/tmp", "tmp", "tls", "a b", "..", "x\\y",
        ] {
            assert!(
                StorageTarget::Local { folder: bad.into() }
                    .validate()
                    .is_err(),
                "{bad}"
            );
        }
        for good in ["blobs", "blobs-2027", "files_2"] {
            assert!(StorageTarget::Local {
                folder: good.into()
            }
            .validate()
            .is_ok());
        }
    }

    #[test]
    fn s3_needs_https_unless_allowed() {
        let mut t = StorageTarget::S3 {
            endpoint: "http://minio.lan:9000".into(),
            bucket: "b".into(),
            region: String::new(),
            access_key_id: "k".into(),
            secret_access_key: "s".into(),
            allow_http: false,
            virtual_hosted_style: false,
        };
        assert!(t.validate().is_err());
        if let StorageTarget::S3 { allow_http, .. } = &mut t {
            *allow_http = true;
        }
        assert!(t.validate().is_ok());
        assert!(!format!("{t:?}").contains("\"s\""));
    }
}
