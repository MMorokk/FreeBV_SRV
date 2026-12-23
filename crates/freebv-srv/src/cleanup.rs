//! Removing files nothing uses anymore (part of the hourly housekeeping).
//!
//! Two steps:
//!
//! 1. **Loose uploads.** An upload gives its sender a reference to the file
//!    (and, for private and staged uploads, charges their space). A reference
//!    that none of the sender's own devices, synced notes or open
//!    submissions uses for a day is dropped, which frees that space after a
//!    device is deleted or a file taken out of it.
//! 2. **Unused files.** A stored file that no reference, device, submission
//!    or public note names any more for an hour is deleted from storage.
//!
//! Uploads and the compressor hold [`Storage::keep`]; removal holds
//! [`Storage::removing`], so a file is never removed while someone stores
//! it again. Nothing is removed while files are being moved to another
//! storage.

use rusqlite::{params, Connection, OptionalExtension};

use crate::db::{self, Db, DbError};
use crate::storage::{Storage, StorageError};
use freebv_api::blob::Encoding;
use freebv_api::BlobHash;

/// How long an upload may sit unused before its reference is dropped:
/// long enough to upload files and then create the device.
pub const LOOSE_AFTER_SECS: i64 = 24 * 3600;
/// How long an unreferenced file stays before it is deleted.
pub const UNUSED_AFTER_SECS: i64 = 3600;
const BATCH: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum CleanupError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// What one run removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cleaned {
    pub references: usize,
    pub files: usize,
    pub bytes: u64,
}

/// Drops references nothing of their user's has used for
/// [`LOOSE_AFTER_SECS`]: staged ones no open submission names, and other
/// uploads.
pub fn release_references(c: &Connection, now: i64) -> Result<usize, DbError> {
    let staged = c.execute(
        "DELETE FROM blob_refs WHERE staged = 1 AND created < ?1 AND NOT EXISTS (
             SELECT 1 FROM submission_files f
             JOIN submissions s ON s.id = f.submission_id
             WHERE f.hash = blob_refs.hash AND s.submitter = blob_refs.user_id
               AND s.state IN ('pending', 'changes_requested'))",
        [now - LOOSE_AFTER_SECS],
    )?;
    let loose = c.execute(
        "DELETE FROM blob_refs WHERE staged = 0 AND created < ?1
           AND NOT EXISTS (
             SELECT 1 FROM device_files f JOIN devices d ON d.id = f.device_id
             WHERE f.hash = blob_refs.hash AND d.owner = blob_refs.user_id)
           AND NOT EXISTS (
             SELECT 1 FROM submission_files f
             JOIN submissions s ON s.id = f.submission_id
             WHERE f.hash = blob_refs.hash AND s.submitter = blob_refs.user_id
               AND s.state IN ('pending', 'changes_requested'))
           AND NOT EXISTS (
             SELECT 1 FROM records r, json_each(r.body, '$.photos') p
             WHERE r.owner_id = blob_refs.user_id AND r.kind = 'note'
               AND json_extract(p.value, '$.blob') = lower(hex(blob_refs.hash)))",
        [now - LOOSE_AFTER_SECS],
    )?;
    Ok(staged + loose)
}

/// What makes a stored file unused, for `b` = the blobs row.
const UNUSED: &str = "b.created < ?1
    AND NOT EXISTS (SELECT 1 FROM blob_refs r WHERE r.hash = b.hash)
    AND NOT EXISTS (SELECT 1 FROM device_files f WHERE f.hash = b.hash)
    AND NOT EXISTS (SELECT 1 FROM submission_files s WHERE s.hash = b.hash)
    AND NOT EXISTS (SELECT 1 FROM device_record_photos p WHERE p.hash = b.hash)";

/// Up to `limit` unused files: hash, encoding and size.
pub fn unused(
    c: &Connection,
    now: i64,
    limit: usize,
) -> Result<Vec<(BlobHash, Encoding, u64)>, DbError> {
    let mut st = c.prepare(&format!(
        "SELECT b.hash, b.encoding, b.stored_size FROM blobs b WHERE {UNUSED} LIMIT ?2"
    ))?;
    let rows = st
        .query_map(params![now - UNUSED_AFTER_SECS, limit as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(h, e, n)| {
            let h: [u8; 32] = h
                .try_into()
                .map_err(|_| DbError::Corrupt("blob hash".into()))?;
            let hash = BlobHash::from_bytes(h);
            let enc = Encoding::parse(&e).ok_or_else(|| DbError::Corrupt(e.clone()))?;
            Ok((hash, enc, n.max(0) as u64))
        })
        .collect()
}

/// Deletes the blobs row if the file is still unused. Its extract goes
/// with it.
pub fn forget(c: &Connection, hash: &BlobHash, now: i64) -> Result<bool, DbError> {
    let gone = c
        .query_row(
            &format!("DELETE FROM blobs AS b WHERE b.hash = ?2 AND {UNUSED} RETURNING 1"),
            params![now - UNUSED_AFTER_SECS, hash.as_bytes().as_slice()],
            |_| Ok(()),
        )
        .optional()?;
    Ok(gone.is_some())
}

/// Runs both steps.
pub async fn run(db: &Db, storage: &Storage) -> Result<Cleaned, CleanupError> {
    let now = db::now();
    let mut out = Cleaned {
        references: db.run(move |c| release_references(c, now)).await?,
        ..Cleaned::default()
    };
    if storage.is_mirroring() {
        return Ok(out);
    }
    loop {
        let todo = db.run(move |c| unused(c, now, BATCH)).await?;
        if todo.is_empty() {
            break;
        }
        let _alone = storage.removing().await;
        let mut removed_any = false;
        for (hash, enc, size) in todo {
            if !db.run(move |c| forget(c, &hash, now)).await? {
                continue;
            }
            removed_any = true;
            // Both copies: a compressed one may be half-way written.
            storage.delete(&hash, enc).await?;
            let other = match enc {
                Encoding::Identity => Encoding::Zstd,
                Encoding::Zstd => Encoding::Identity,
            };
            storage.delete(&hash, other).await?;
            out.files += 1;
            out.bytes += size;
        }
        if !removed_any {
            break;
        }
    }
    Ok(out)
}
