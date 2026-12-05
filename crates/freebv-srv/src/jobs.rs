//! Background work that must not slow an upload down.

use crate::db::{self, Db, DbError};
use crate::storage::{Storage, StorageError};
use freebv_api::blob::Encoding;

#[derive(Debug, thiserror::Error)]
pub enum JobError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Tries zstd on up to `batch` blobs that haven't been tried yet. Returns how
/// many it looked at.
///
/// Order matters for readers: the `.zst` copy is written first, then the
/// database switches to it, and only then is the uncompressed copy deleted,
/// so a download started at any moment finds a copy to send.
pub async fn compress_pending(db: &Db, storage: &Storage, batch: usize) -> Result<usize, JobError> {
    // Wait while files are being moved to another place.
    if storage.is_mirroring() {
        return Ok(0);
    }
    let todo = db.run(move |c| db::blobs_to_compress(c, batch)).await?;
    for b in &todo {
        if b.encoding != Encoding::Identity {
            let h = b.hash;
            db.run(move |c| db::set_compressed(c, &h, None)).await?;
            continue;
        }
        let packed = storage.try_compress(&b.hash, b.size).await?;
        let h = b.hash;
        db.run(move |c| db::set_compressed(c, &h, packed)).await?;
        if packed.is_some() {
            storage.delete(&b.hash, Encoding::Identity).await?;
        }
    }
    Ok(todo.len())
}
