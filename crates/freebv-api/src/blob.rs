//! Blob transfer: asking what the server lacks, uploading, downloading.
//!
//! `PUT /api/v1/blobs/{hash}` takes the file's bytes, either as they are or
//! zstd-compressed (see [`ENCODING_HEADER`]). `GET /api/v1/blobs/{hash}`
//! returns the bytes exactly as stored, with the encoding in the same header.
//! The client must unpack with a size limit and check the hash.
//!
//! A custom header is used instead of `Content-Encoding` so that proxies and
//! HTTP libraries never unpack (or re-pack) the body on their own.

use serde::{Deserialize, Serialize};

use crate::BlobHash;

/// How the body is encoded: `identity` or `zstd`.
pub const ENCODING_HEADER: &str = "x-freebv-encoding";
/// Original (uncompressed) size in bytes.
pub const SIZE_HEADER: &str = "x-freebv-size";
/// BLAKE3 hash of the original bytes.
pub const HASH_HEADER: &str = "x-freebv-blake3";

/// Most hashes in one [`MissingRequest`].
pub const MAX_MISSING_BATCH: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Identity,
    Zstd,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Zstd => "zstd",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "identity" => Some(Self::Identity),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// `POST /api/v1/blobs/missing`: which of these does the server need?
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingRequest {
    pub hashes: Vec<BlobHash>,
}

/// The hashes the client must upload. A hash the server stores but the
/// caller can't already read is listed too: knowing a hash never grants
/// access to a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingResponse {
    pub missing: Vec<BlobHash>,
}

/// Reply to a finished upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStored {
    pub hash: BlobHash,
    pub size: u64,
}
