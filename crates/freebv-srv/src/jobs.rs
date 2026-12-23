//! Background work that must not slow an upload down.

use crate::db::{self, BlobRow, Db, DbError};
use crate::search::NoteEntry;
use crate::storage::{BlobStream, Storage, StorageError};
use freebv_api::blob::Encoding;
use freebv_api::device::Visibility;
use freebv_api::sync::SyncRecord;

#[derive(Debug, thiserror::Error)]
pub enum JobError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Search(#[from] crate::search::SearchError),
}

/// Opens a stored blob, given its database row. The compressor may switch a
/// file to its packed copy after `row` was read and delete the other one;
/// the row is then read again. Returns the row that matches the stream.
pub async fn open_blob(
    db: &Db,
    storage: &Storage,
    mut row: BlobRow,
) -> Result<(BlobRow, BlobStream), StorageError> {
    loop {
        match storage.get(&row.hash, row.encoding).await {
            Err(StorageError::NotFound) => {
                let h = row.hash;
                let now = db.run(move |c| db::blob(c, &h)).await;
                match now.map_err(|e| StorageError::Io(std::io::Error::other(e)))? {
                    // Packing happens once, so this ends.
                    Some(r) if r.encoding != row.encoding => row = r,
                    _ => return Err(StorageError::NotFound),
                }
            }
            r => return r.map(|s| (row, s)),
        }
    }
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
        let _keep = storage.keep().await;
        // Removed as unused since the list was read.
        let h = b.hash;
        if db.run(move |c| db::blob(c, &h)).await?.is_none() {
            continue;
        }
        if b.encoding != Encoding::Identity {
            let h = b.hash;
            db.run(move |c| db::set_compressed(c, &h, None)).await?;
            continue;
        }
        let packed = match storage.try_compress(&b.hash, b.size).await {
            // Leave it, or it would keep every later file from its turn.
            Err(StorageError::NotFound) => {
                tracing::error!("file {} is missing from the storage", b.hash);
                None
            }
            r => r?,
        };
        let h = b.hash;
        db.run(move |c| db::set_compressed(c, &h, packed)).await?;
        if packed.is_some() {
            storage.delete(&b.hash, Encoding::Identity).await?;
        }
    }
    Ok(todo.len())
}

/// Bytes of file summaries indexed for one device.
const INDEX_READS: usize = 64 << 20;

/// Reads up to `batch` waiting files with the sandboxed parser (when one is
/// set up), then rewrites the search entries of up to `batch` queued
/// devices. Returns how much it did.
pub async fn index_pending(st: &crate::app::AppState, batch: usize) -> Result<usize, JobError> {
    use crate::extract;
    use futures::TryStreamExt;
    let mut done = 0;
    let exe = st.extractor();
    if let Some(exe) = exe {
        let todo = st.db.run(move |c| db::pending_extracts(c, batch)).await?;
        for (hash, kind, ext) in todo {
            let row = st.db.run(move |c| db::blob(c, &hash)).await?;
            let res: Result<extract::Summary, String> = match row {
                None => Err("file is gone".into()),
                Some(r) if r.size > extract::MAX_INPUT => Err("file too large to read".into()),
                Some(r) => {
                    let data = match open_blob(&st.db, &st.storage, r).await {
                        Ok((r, stream)) => {
                            let stored: Vec<u8> = stream
                                .try_fold(
                                    Vec::with_capacity(r.stored_size as usize),
                                    |mut v, b| async move {
                                        v.extend_from_slice(&b);
                                        Ok(v)
                                    },
                                )
                                .await?;
                            match r.encoding {
                                Encoding::Identity => Ok(stored),
                                Encoding::Zstd => unpack(&stored, r.size),
                            }
                        }
                        // It won't come back by waiting; go on with the rest.
                        Err(StorageError::NotFound) => {
                            Err("the file is missing from the server's storage".into())
                        }
                        Err(e) => return Err(e.into()),
                    };
                    match data {
                        Ok(d) => extract::run(&exe, kind, &ext, d)
                            .await
                            .map_err(|e| e.to_string()),
                        Err(e) => Err(e),
                    }
                }
            };
            if let Err(e) = &res {
                tracing::info!("could not read {hash} as {}: {e}", kind.as_str());
            }
            st.db
                .run(move |c| db::set_extract(c, &hash, res.as_ref().map_err(String::as_str)))
                .await?;
            done += 1;
        }
    }
    // Take the batch off the queue before reading the devices: a change
    // made while we index queues the device again, so it is never lost.
    let rows = st
        .db
        .run(move |c| {
            let ids = db::index_queue(c, batch)?;
            let mut rows = Vec::with_capacity(ids.len());
            for id in ids {
                db::unqueue_index(c, &id)?;
                let row = db::device(c, &id)?;
                let groups: Vec<String> = db::device_shares(c, &id)?
                    .into_iter()
                    .map(|(g, _, _)| g)
                    .collect();
                let mut files = Vec::new();
                let mut left = INDEX_READS;
                if let Some(r) = &row {
                    for f in &r.device.files {
                        if let Some(s) = db::extract_summary(c, &f.blob, &mut left)? {
                            files.push((f.kind, s, f.blob));
                        }
                    }
                }
                let notes = match &row {
                    Some(r) if r.visibility == Visibility::Public => note_entries(c, &id)?,
                    _ => Vec::new(),
                };
                rows.push((id, row, groups, files, notes));
            }
            Ok(rows)
        })
        .await?;
    if rows.is_empty() {
        return Ok(done);
    }
    let ids: Vec<String> = rows.iter().map(|(id, ..)| id.clone()).collect();
    let search = st.search.clone();
    let st2 = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        for (id, row, groups, files, notes) in &rows {
            let files: Vec<_> = files
                .iter()
                .map(|(kind, s, blob)| (*kind, with_plugin_terms(&st2, s, blob)))
                .collect();
            let files = &files;
            match row {
                Some(r) => {
                    search.put(
                        &r.device,
                        r.visibility,
                        r.owner_id.as_deref(),
                        groups,
                        files,
                    )?;
                    search.put_notes(&r.device, notes)?;
                }
                None => search.remove(id)?,
            }
        }
        search.commit()
    })
    .await
    .map_err(|e| DbError::Corrupt(e.to_string()));
    if !matches!(res, Ok(Ok(()))) {
        st.search.rollback();
        let again = ids.clone();
        st.db
            .run(move |c| {
                for id in &again {
                    db::queue_device_id(c, id)?;
                }
                Ok(())
            })
            .await?;
    }
    res??;
    done += ids.len();
    Ok(done)
}

/// A device's public notes, for the index.
fn note_entries(c: &rusqlite::Connection, device: &str) -> Result<Vec<NoteEntry>, DbError> {
    let mut out = Vec::new();
    for (board, kind, body, _) in crate::submissions_db::records(c, device)? {
        if kind != "note" {
            continue;
        }
        let SyncRecord::Note(n) = crate::sync::parse_row(&kind, &body)? else {
            continue;
        };
        if n.meta.deleted_ms.is_some() {
            continue;
        }
        out.push(NoteEntry {
            id: n.id.to_string(),
            board: board.to_string(),
            text: format!("{} {} {}", n.target.label(), n.tags.join(" "), n.text),
        });
    }
    Ok(out)
}

fn unpack(stored: &[u8], size: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut d = zstd::stream::read::Decoder::new(stored).map_err(|e| e.to_string())?;
    d.window_log_max(27).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(size as usize);
    d.take(size + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() as u64 != size {
        return Err("stored file has the wrong size".into());
    }
    Ok(out)
}

/// Runs [`index_pending`] until nothing is left, then waits to be woken.
pub async fn indexer(st: crate::app::AppState) {
    loop {
        match index_pending(&st, 8).await {
            Ok(0) => {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(300),
                    st.index_wake.notified(),
                )
                .await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("indexer: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        }
    }
}

/// Adds the words server plugins give for a file (`search.index`) to its
/// text.
fn with_plugin_terms(
    st: &crate::app::AppState,
    s: &crate::extract::Summary,
    blob: &freebv_api::BlobHash,
) -> crate::extract::Summary {
    let mut s = s.clone();
    if !st.plugins.handles("search.index") {
        return s;
    }
    // Names only, capped: plugins see what search already holds.
    let mut text = String::new();
    for w in s.parts.iter().chain(&s.values).chain(&s.nets) {
        if text.len() + w.len() + 1 > 256 << 10 {
            break;
        }
        text.push_str(w);
        text.push(' ');
    }
    let item = freebv_plugin_host::server::wit::IndexItem {
        hash: blob.to_string(),
        format: s.format.clone(),
        text,
    };
    let terms = st.plugins.index_terms(&item);
    if !terms.is_empty() {
        if !s.text.is_empty() {
            s.text.push(' ');
        }
        s.text.push_str(&terms.join(" "));
    }
    s
}
