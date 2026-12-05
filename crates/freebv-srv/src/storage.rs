//! Content-addressed blob storage on local disk or an S3-compatible bucket.
//!
//! Every file is stored once, under its BLAKE3 hash:
//! `blobs/ab/cd/<hash>` as uploaded, or `blobs/ab/cd/<hash>.zst` once the
//! background compressor has found that zstd saves enough. The database, not
//! this module, records which of the two exists.
//!
//! Uploads are spooled to a temporary file while being counted, then hashed
//! (and unpacked, if the client sent zstd) with hard size limits, and only a
//! file whose hash matches is ever moved into the store. Nothing here holds a
//! whole file in memory.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use freebv_api::blob::Encoding;
use freebv_api::BlobHash;
use futures::stream::BoxStream;
use futures::{Stream, StreamExt};
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload, WriteMultipart};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;

/// zstd level for stored blobs. Slow to pack, but packing happens once in the
/// background and unpacking stays around 1 GB/s whatever the level.
pub const ZSTD_LEVEL: i32 = 19;

/// Keep the compressed copy only if it is at most this share of the original
/// (saves at least 13%).
pub const KEEP_IF_AT_MOST: f64 = 0.87;

/// Files up to this size are sent to the store in one request; larger ones
/// go up in parts of this size.
const PART_SIZE: usize = 8 << 20;

/// Read buffer for hashing and copying.
const BUF: usize = 256 << 10;

/// Where blobs live.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageConfig {
    /// A directory on the server's disk.
    Local { path: PathBuf },
    /// Any S3-compatible bucket: Hetzner, Backblaze B2, Cloudflare R2,
    /// Wasabi, MinIO, Garage, AWS.
    S3 {
        /// For example `https://fsn1.your-objectstorage.com`. Empty for AWS.
        #[serde(default)]
        endpoint: String,
        bucket: String,
        #[serde(default = "default_region")]
        region: String,
        access_key_id: String,
        secret_access_key: String,
        /// Only for a local MinIO in tests or on a LAN; never needed for a
        /// hosted provider.
        #[serde(default)]
        allow_http: bool,
        /// Some providers need `bucket.host` addressing instead of
        /// `host/bucket`.
        #[serde(default)]
        virtual_hosted_style: bool,
    },
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

impl fmt::Debug for StorageConfig {
    // Hand-written so the secret key never reaches a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { path } => f.debug_struct("Local").field("path", path).finish(),
            Self::S3 {
                endpoint,
                bucket,
                region,
                allow_http,
                ..
            } => f
                .debug_struct("S3")
                .field("endpoint", endpoint)
                .field("bucket", bucket)
                .field("region", region)
                .field("allow_http", allow_http)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("the file is larger than the limit of {limit} bytes")]
    TooLarge { limit: u64 },
    #[error("the file's hash is {actual}, not {expected}")]
    HashMismatch {
        expected: BlobHash,
        actual: BlobHash,
    },
    #[error("the zstd data is damaged")]
    BadZstd,
    #[error("blob not found")]
    NotFound,
    #[error("upload stream failed: {0}")]
    Body(String),
    #[error("storage: {0}")]
    Store(#[from] object_store::Error),
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
}

/// A blob that passed every check and now sits in a temporary file, ready to
/// be stored.
#[derive(Debug)]
pub struct Verified {
    pub hash: BlobHash,
    /// Original size.
    pub size: u64,
    file: NamedTempFile,
}

/// The blob store.
#[derive(Clone)]
pub struct Storage {
    store: Arc<dyn ObjectStore>,
    tmp: PathBuf,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("store", &self.store.to_string())
            .finish()
    }
}

/// Object key for a blob in a given encoding.
pub fn key(hash: &BlobHash, enc: Encoding) -> ObjPath {
    let h = hash.to_string();
    let ext = match enc {
        Encoding::Identity => "",
        Encoding::Zstd => ".zst",
    };
    // The hash is validated hex, so these segments can't contain `/` or `..`.
    ObjPath::from(format!("blobs/{}/{}/{h}{ext}", &h[..2], &h[2..4]))
}

impl Storage {
    /// Opens the store described by `cfg`. `tmp` holds upload spool files and
    /// should be on the server's own disk.
    pub fn open(cfg: &StorageConfig, tmp: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let store: Arc<dyn ObjectStore> = match cfg {
            StorageConfig::Local { path } => {
                std::fs::create_dir_all(path)?;
                Arc::new(object_store::local::LocalFileSystem::new_with_prefix(path)?)
            }
            StorageConfig::S3 {
                endpoint,
                bucket,
                region,
                access_key_id,
                secret_access_key,
                allow_http,
                virtual_hosted_style,
            } => {
                let mut b = object_store::aws::AmazonS3Builder::new()
                    .with_bucket_name(bucket)
                    .with_region(region)
                    .with_access_key_id(access_key_id)
                    .with_secret_access_key(secret_access_key)
                    .with_allow_http(*allow_http)
                    .with_virtual_hosted_style_request(*virtual_hosted_style);
                if !endpoint.is_empty() {
                    b = b.with_endpoint(endpoint);
                }
                Arc::new(b.build()?)
            }
        };
        Self::with_store(store, tmp)
    }

    /// Wraps any object store; used by tests with an in-memory store.
    pub fn with_store(
        store: Arc<dyn ObjectStore>,
        tmp: impl Into<PathBuf>,
    ) -> Result<Self, StorageError> {
        let tmp = tmp.into();
        std::fs::create_dir_all(&tmp)?;
        Ok(Self { store, tmp })
    }

    /// Receives an upload: spools `body` to disk (refusing more than
    /// `max_size` bytes on the wire), unpacks it if `enc` is zstd (refusing
    /// more than `max_size` original bytes), and checks that its BLAKE3 hash
    /// is `expected`.
    pub async fn receive<S, E>(
        &self,
        expected: BlobHash,
        enc: Encoding,
        mut body: S,
        max_size: u64,
    ) -> Result<Verified, StorageError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: fmt::Display,
    {
        let spool = NamedTempFile::new_in(&self.tmp)?;
        let mut out = tokio::fs::File::from_std(spool.reopen()?);
        let mut n: u64 = 0;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| StorageError::Body(e.to_string()))?;
            n += chunk.len() as u64;
            if n > max_size {
                return Err(StorageError::TooLarge { limit: max_size });
            }
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        drop(out);

        let tmp = self.tmp.clone();
        tokio::task::spawn_blocking(move || verify_spooled(spool, enc, expected, max_size, &tmp))
            .await
            .map_err(|e| StorageError::Io(io::Error::other(e)))?
    }

    /// Puts a verified blob into the store, as uploaded (uncompressed).
    pub async fn put(&self, v: Verified) -> Result<(), StorageError> {
        self.put_file(&key(&v.hash, Encoding::Identity), v.file.path(), v.size)
            .await
    }

    async fn put_file(&self, at: &ObjPath, file: &Path, size: u64) -> Result<(), StorageError> {
        let mut f = tokio::fs::File::open(file).await?;
        if size <= PART_SIZE as u64 {
            let mut buf = Vec::with_capacity(size as usize);
            tokio::io::AsyncReadExt::read_to_end(&mut f, &mut buf).await?;
            self.store.put(at, PutPayload::from(buf)).await?;
            return Ok(());
        }
        let upload = self.store.put_multipart(at).await?;
        let mut w = WriteMultipart::new_with_chunk_size(upload, PART_SIZE);
        let mut buf = vec![0u8; PART_SIZE];
        loop {
            let read = tokio::io::AsyncReadExt::read(&mut f, &mut buf).await;
            match read {
                Ok(0) => break,
                Ok(k) => {
                    if let Err(e) = w.wait_for_capacity(4).await {
                        return Err(e.into());
                    }
                    w.write(&buf[..k]);
                }
                Err(e) => {
                    let _ = w.abort().await;
                    return Err(e.into());
                }
            }
        }
        w.finish().await?;
        Ok(())
    }

    /// Streams a blob exactly as stored.
    pub async fn get(
        &self,
        hash: &BlobHash,
        enc: Encoding,
    ) -> Result<BoxStream<'static, Result<Bytes, StorageError>>, StorageError> {
        match self.store.get(&key(hash, enc)).await {
            Ok(r) => Ok(r
                .into_stream()
                .map(|c| c.map_err(StorageError::from))
                .boxed()),
            Err(object_store::Error::NotFound { .. }) => Err(StorageError::NotFound),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether a blob is stored in this encoding.
    pub async fn exists(&self, hash: &BlobHash, enc: Encoding) -> Result<bool, StorageError> {
        match self.store.head(&key(hash, enc)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Deletes one stored copy. Deleting something already gone is fine.
    pub async fn delete(&self, hash: &BlobHash, enc: Encoding) -> Result<(), StorageError> {
        match self.store.delete(&key(hash, enc)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Tries zstd on an uncompressed blob. If that saves enough, stores the
    /// `.zst` copy and returns its size; the caller records it in the
    /// database and then deletes the uncompressed copy. Returns `None` when
    /// the blob is kept as it is.
    pub async fn try_compress(
        &self,
        hash: &BlobHash,
        size: u64,
    ) -> Result<Option<u64>, StorageError> {
        // Download to a spool file, compress it on a blocking thread.
        let raw = NamedTempFile::new_in(&self.tmp)?;
        {
            let mut out = tokio::fs::File::from_std(raw.reopen()?);
            let mut s = self.get(hash, Encoding::Identity).await?;
            while let Some(c) = s.next().await {
                out.write_all(&c?).await?;
            }
            out.flush().await?;
        }
        let tmp = self.tmp.clone();
        let packed = tokio::task::spawn_blocking(move || -> Result<_, StorageError> {
            let packed = NamedTempFile::new_in(&tmp)?;
            let mut enc = zstd::Encoder::new(packed.reopen()?, ZSTD_LEVEL)?;
            enc.include_checksum(true)?;
            enc.set_pledged_src_size(Some(size))?;
            io::copy(&mut raw.reopen()?, &mut enc)?;
            enc.finish()?.sync_all()?;
            let len = packed.as_file().metadata()?.len();
            Ok((packed, len))
        })
        .await
        .map_err(|e| StorageError::Io(io::Error::other(e)))??;
        let (file, len) = packed;
        if (len as f64) > (size as f64) * KEEP_IF_AT_MOST {
            return Ok(None);
        }
        self.put_file(&key(hash, Encoding::Zstd), file.path(), len)
            .await?;
        Ok(Some(len))
    }
}

/// Hashes a spooled upload, unpacking it first if it is zstd.
fn verify_spooled(
    spool: NamedTempFile,
    enc: Encoding,
    expected: BlobHash,
    max_size: u64,
    tmp: &Path,
) -> Result<Verified, StorageError> {
    let (file, size, actual) = match enc {
        Encoding::Identity => {
            let mut h = blake3::Hasher::new();
            let size = copy_limited(&mut spool.reopen()?, &mut h, max_size)?;
            (spool, size, h.finalize())
        }
        Encoding::Zstd => {
            let out = NamedTempFile::new_in(tmp)?;
            let mut dec = zstd::Decoder::new(spool.reopen()?).map_err(|_| StorageError::BadZstd)?;
            // A window over 128 MiB would let a tiny upload claim a lot of
            // decoder memory.
            dec.window_log_max(27).map_err(|_| StorageError::BadZstd)?;
            let mut w = HashingWriter {
                h: blake3::Hasher::new(),
                w: io::BufWriter::new(out.reopen()?),
            };
            let size = copy_limited(&mut dec, &mut w, max_size).map_err(|e| match e {
                StorageError::Io(_) => StorageError::BadZstd,
                other => other,
            })?;
            w.w.flush()?;
            (out, size, w.h.finalize())
        }
    };
    let actual = BlobHash::from_bytes(*actual.as_bytes());
    if actual != expected {
        return Err(StorageError::HashMismatch { expected, actual });
    }
    Ok(Verified {
        hash: actual,
        size,
        file,
    })
}

/// Copies at most `limit` bytes; one byte more is an error, so a zip bomb
/// stops as soon as it passes the limit.
fn copy_limited(r: &mut impl Read, w: &mut impl Write, limit: u64) -> Result<u64, StorageError> {
    let mut buf = vec![0u8; BUF];
    let mut n: u64 = 0;
    loop {
        let k = match r.read(&mut buf) {
            Ok(0) => return Ok(n),
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        n += k as u64;
        if n > limit {
            return Err(StorageError::TooLarge { limit });
        }
        w.write_all(&buf[..k])?;
    }
}

struct HashingWriter<W> {
    h: blake3::Hasher,
    w: W,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let k = self.w.write(b)?;
        self.h.update(&b[..k]);
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// BLAKE3 of a byte slice as a [`BlobHash`].
pub fn hash_bytes(b: &[u8]) -> BlobHash {
    BlobHash::from_bytes(*blake3::hash(b).as_bytes())
}
