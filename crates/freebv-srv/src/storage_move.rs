//! Moving every stored file to another place (disk folder or S3 bucket)
//! from the admin panel, while the server keeps running.
//!
//! 1. Writes and deletes start going to both places (the mirror), so files
//!    uploaded during the move are not missed. The compressor waits.
//! 2. Every blob the database knows is copied and read back; its BLAKE3
//!    must match the original's.
//! 3. A final pass checks that every blob is there, copying any stragglers.
//! 4. The new place is saved in the database (it then overrides the config
//!    file) and the server switches to it. The old copies stay where they
//!    were, for the admin to delete once happy.
//!
//! A failure or cancel at any point leaves the server on the old place.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use freebv_api::blob::Encoding;
use freebv_api::perm::builtin;
use freebv_api::storage::{MoveState, StorageMove, StorageStatus, StorageTarget};
use freebv_api::{BlobHash, ErrorCode};
use futures::StreamExt;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use tokio::io::AsyncWriteExt;

use crate::app::{AppState, User};
use crate::db::{self, BlobRow};
use crate::error::{AppError, AppResult};
use crate::storage::{build_store, key, put_file_to, StorageConfig, StorageError};

/// Meta key holding the place chosen in the app, as JSON.
pub const META_KEY: &str = "storage";

/// Copies running at once.
const PARALLEL: usize = 4;

/// The place chosen in the app, if any.
pub fn saved(c: &rusqlite::Connection) -> Result<Option<StorageConfig>, db::DbError> {
    match db::meta(c, META_KEY)? {
        Some(j) => serde_json::from_str(&j)
            .map(Some)
            .map_err(|e| db::DbError::Corrupt(e.to_string())),
        None => Ok(None),
    }
}

/// Turns what the admin typed into a storage config. Local folders always
/// live inside the data folder.
pub fn target_config(t: &StorageTarget, data_dir: &Path) -> Result<StorageConfig, AppError> {
    t.validate().map_err(AppError::bad)?;
    Ok(match t.clone() {
        StorageTarget::Local { folder } => {
            let base = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
            StorageConfig::Local {
                path: base.join(folder),
            }
        }
        StorageTarget::S3 {
            endpoint,
            bucket,
            region,
            access_key_id,
            secret_access_key,
            allow_http,
            virtual_hosted_style,
        } => StorageConfig::S3 {
            endpoint: endpoint.trim().trim_end_matches('/').to_owned(),
            bucket: bucket.trim().to_owned(),
            region: if region.trim().is_empty() {
                "us-east-1".to_owned()
            } else {
                region.trim().to_owned()
            },
            access_key_id: access_key_id.trim().to_owned(),
            secret_access_key: secret_access_key.trim().to_owned(),
            allow_http,
            virtual_hosted_style,
        },
    })
}

/// Both name the same place. A folder from the config file may be written
/// relative to where the server was started.
fn same_place(a: &StorageConfig, b: &StorageConfig) -> bool {
    match (a, b) {
        (StorageConfig::Local { path: a }, StorageConfig::Local { path: b }) => {
            match (std::path::absolute(a), std::path::absolute(b)) {
                (Ok(a), Ok(b)) => a == b,
                _ => a == b,
            }
        }
        _ => a.info() == b.info(),
    }
}

/// How long a check may take. Well under the 30 s request limit: an
/// unreachable host can otherwise keep the store's retries going.
const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Writes, reads back and deletes a small file. The error is for the admin.
pub async fn check_store(store: &dyn ObjectStore) -> Result<(), String> {
    match tokio::time::timeout(CHECK_TIMEOUT, check_store_inner(store)).await {
        Ok(r) => r,
        Err(_) => Err(format!(
            "can't reach it: no answer within {} seconds",
            CHECK_TIMEOUT.as_secs()
        )),
    }
}

async fn check_store_inner(store: &dyn ObjectStore) -> Result<(), String> {
    let probe = format!("freebv-check/{}", hex::encode(crate::auth::random::<8>()));
    let at = ObjPath::from(probe);
    let body = b"FreeBV storage check".to_vec();
    let res = async {
        store
            .put(&at, PutPayload::from(body.clone()))
            .await
            .map_err(|e| format!("can't write there: {}", short(&e)))?;
        let got = store
            .get(&at)
            .await
            .map_err(|e| format!("can't read back: {}", short(&e)))?
            .bytes()
            .await
            .map_err(|e| format!("can't read back: {}", short(&e)))?;
        if got.as_ref() != body.as_slice() {
            return Err("the file read back differs from what was written".to_owned());
        }
        Ok(())
    }
    .await;
    let _ = store.delete(&at).await;
    res
}

/// A one-line reason without request ids and the like.
fn short(e: &object_store::Error) -> String {
    let s = e.to_string();
    let s = s.lines().next().unwrap_or("").to_owned();
    match s.char_indices().nth(300) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s,
    }
}

pub async fn status(State(st): State<AppState>, u: User) -> AppResult<Json<StorageStatus>> {
    u.require_admin(&st, builtin::MANAGE_STORAGE).await?;
    let (blobs, stored_bytes) = st.db.run(|c| db::blob_totals(c)).await?;
    let (cfg, chosen) = st
        .storage_cfg
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let last_move = st
        .storage_move
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(Json(StorageStatus {
        current: cfg.info(),
        chosen_in_app: chosen,
        blobs,
        stored_bytes,
        last_move,
    }))
}

pub async fn test(
    State(st): State<AppState>,
    u: User,
    Json(t): Json<StorageTarget>,
) -> AppResult<StatusCode> {
    u.require_admin(&st, builtin::MANAGE_STORAGE).await?;
    let cfg = target_config(&t, &st.data_dir)?;
    let store = build_store(&cfg).map_err(|e| AppError::bad(format!("can't use it: {e}")))?;
    check_store(&*store).await.map_err(AppError::bad)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn cancel(State(st): State<AppState>, u: User) -> AppResult<StatusCode> {
    u.require_admin(&st, builtin::MANAGE_STORAGE).await?;
    st.move_cancel.store(true, Ordering::SeqCst);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn start(
    State(st): State<AppState>,
    u: User,
    Json(t): Json<StorageTarget>,
) -> AppResult<(StatusCode, Json<StorageMove>)> {
    u.require_admin(&st, builtin::MANAGE_STORAGE).await?;
    let cfg = target_config(&t, &st.data_dir)?;
    let current = st
        .storage_cfg
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .0
        .clone();
    if same_place(&current, &cfg) {
        return Err(AppError::bad("the files are already there"));
    }
    let store = build_store(&cfg).map_err(|e| AppError::bad(format!("can't use it: {e}")))?;
    check_store(&*store).await.map_err(AppError::bad)?;
    let mv = {
        let mut g = st.storage_move.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|m| m.state == MoveState::Copying) {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "a move is already running",
            ));
        }
        let m = StorageMove {
            target: cfg.info(),
            state: MoveState::Copying,
            total: 0,
            copied: 0,
            bytes_copied: 0,
            started: db::now(),
            finished: None,
            error: String::new(),
        };
        *g = Some(m.clone());
        m
    };
    st.move_cancel.store(false, Ordering::SeqCst);
    let actor = u.id().to_owned();
    let info = cfg.info().location;
    st.db
        .run(move |c| db::audit(c, Some(&actor), "storage.move_start", &info, ""))
        .await?;
    let actor = u.id().to_owned();
    tokio::spawn(run(st.clone(), cfg, store, actor));
    Ok((StatusCode::ACCEPTED, Json(mv)))
}

fn update(st: &AppState, f: impl FnOnce(&mut StorageMove)) {
    if let Some(m) = st
        .storage_move
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        f(m);
    }
}

async fn run(st: AppState, cfg: StorageConfig, store: Arc<dyn ObjectStore>, actor: String) {
    let res = copy_all(&st, &cfg, store).await;
    let (state, error) = match res {
        Ok(()) => (MoveState::Done, String::new()),
        Err(Stop::Cancelled) => (MoveState::Cancelled, String::new()),
        Err(Stop::Failed(e)) => (MoveState::Failed, e),
    };
    if state != MoveState::Done {
        st.storage.end_mirror();
    }
    if !error.is_empty() {
        tracing::error!("storage move failed: {error}");
    }
    update(&st, |m| {
        m.state = state;
        m.error.clone_from(&error);
        m.finished = Some(db::now());
    });
    let action = match state {
        MoveState::Done => "storage.move_done",
        MoveState::Cancelled => "storage.move_cancelled",
        _ => "storage.move_failed",
    };
    let target = cfg.info().location;
    let _ = st
        .db
        .run(move |c| db::audit(c, Some(&actor), action, &target, &error))
        .await;
}

enum Stop {
    Cancelled,
    Failed(String),
}

impl From<db::DbError> for Stop {
    fn from(e: db::DbError) -> Self {
        Stop::Failed(format!("database: {e}"))
    }
}

async fn copy_all(
    st: &AppState,
    cfg: &StorageConfig,
    target: Arc<dyn ObjectStore>,
) -> Result<(), Stop> {
    st.storage.begin_mirror(target.clone());
    let rows = st.db.run(|c| db::all_blobs(c)).await?;
    update(st, |m| m.total = rows.len() as u64);
    copy_rows(st, &target, rows, false).await?;

    // Anything uploaded or compressed before mirroring began but listed
    // after, or changed on the way: check every blob is in the new place.
    let rows = st.db.run(|c| db::all_blobs(c)).await?;
    update(st, |m| m.total = m.total.max(rows.len() as u64));
    copy_rows(st, &target, rows, true).await?;

    if st.storage.mirror_failed() {
        return Err(Stop::Failed(
            "some files written during the move did not reach the new place; try again".into(),
        ));
    }
    if st.move_cancel.load(Ordering::SeqCst) {
        return Err(Stop::Cancelled);
    }
    let j = serde_json::to_string(cfg).map_err(|e| Stop::Failed(e.to_string()))?;
    st.db
        .run(move |c| db::set_meta(c, META_KEY, Some(&j)))
        .await?;
    st.storage.switch_to_mirror().await;
    *st.storage_cfg.lock().unwrap_or_else(|e| e.into_inner()) = (cfg.clone(), true);
    tracing::info!("files now live in {}", cfg.info().location);
    Ok(())
}

async fn copy_rows(
    st: &AppState,
    target: &Arc<dyn ObjectStore>,
    rows: Vec<BlobRow>,
    only_missing: bool,
) -> Result<(), Stop> {
    let mut jobs = futures::stream::iter(rows)
        .map(|row| {
            let st = st.clone();
            let target = target.clone();
            async move {
                if st.move_cancel.load(Ordering::SeqCst) {
                    return Err(Stop::Cancelled);
                }
                copy_blob(&st, &target, row, only_missing).await
            }
        })
        .buffer_unordered(PARALLEL);
    while let Some(r) = jobs.next().await {
        let bytes = r?;
        if !only_missing || bytes > 0 {
            update(st, |m| {
                if !only_missing {
                    m.copied += 1;
                }
                m.bytes_copied += bytes;
            });
        }
    }
    Ok(())
}

/// Copies one blob as stored now. Returns the bytes copied (0 when
/// `only_missing` and it was already there).
async fn copy_blob(
    st: &AppState,
    target: &Arc<dyn ObjectStore>,
    row: BlobRow,
    only_missing: bool,
) -> Result<u64, Stop> {
    // The compressor may have switched the encoding since the list was
    // made; retry with the database's current answer.
    let mut row = row;
    for _ in 0..3 {
        let at = key(&row.hash, row.encoding);
        if only_missing {
            match target.head(&at).await {
                Ok(m) if m.size == row.stored_size => return Ok(0),
                Ok(_) | Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(Stop::Failed(format!("checking {at}: {}", short(&e)))),
            }
        }
        match copy_verified(st, target, &row.hash, row.encoding, &at).await {
            Ok(n) => return Ok(n),
            Err(StorageError::NotFound) => {
                let h = row.hash;
                match st.db.run(move |c| db::blob(c, &h)).await? {
                    Some(r) if r.encoding != row.encoding => row = r,
                    // Deleted meanwhile: nothing to copy.
                    None => return Ok(0),
                    Some(_) => {
                        return Err(Stop::Failed(format!(
                            "{at} is missing from the current storage"
                        )))
                    }
                }
            }
            Err(e) => return Err(Stop::Failed(format!("copying {at}: {e}"))),
        }
    }
    Err(Stop::Failed(format!(
        "{} kept changing while being copied",
        row.hash
    )))
}

/// Copies one object through a spool file and reads the copy back. Both
/// must hash the same; an uncompressed blob must also match its name.
async fn copy_verified(
    st: &AppState,
    target: &Arc<dyn ObjectStore>,
    hash: &BlobHash,
    enc: Encoding,
    at: &ObjPath,
) -> Result<u64, StorageError> {
    let spool = tempfile::NamedTempFile::new_in(st.storage.tmp_dir())?;
    let mut h = blake3::Hasher::new();
    let mut n = 0u64;
    {
        let mut out = tokio::fs::File::from_std(spool.reopen()?);
        let mut s = st.storage.get(hash, enc).await?;
        while let Some(c) = s.next().await {
            let c = c?;
            h.update(&c);
            n += c.len() as u64;
            out.write_all(&c).await?;
        }
        out.flush().await?;
    }
    let src = h.finalize();
    if enc == Encoding::Identity && BlobHash::from_bytes(*src.as_bytes()) != *hash {
        return Err(StorageError::HashMismatch {
            expected: *hash,
            actual: BlobHash::from_bytes(*src.as_bytes()),
        });
    }
    put_file_to(&**target, at, spool.path(), n).await?;
    let mut h = blake3::Hasher::new();
    let mut s = target.get(at).await?.into_stream();
    while let Some(c) = s.next().await {
        h.update(&c?);
    }
    if h.finalize() != src {
        return Err(StorageError::Io(std::io::Error::other(
            "the copy read back differs from the original",
        )));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_folder_is_the_same_place() {
        let data = Path::new("data");
        let now = StorageConfig::Local {
            path: data.join("blobs"),
        };
        let to = |folder: &str| {
            let t = StorageTarget::Local {
                folder: folder.into(),
            };
            target_config(&t, data).unwrap()
        };
        assert!(same_place(&now, &to("blobs")));
        assert!(!same_place(&now, &to("blobs2")));
    }

    #[test]
    fn long_errors_are_cut_between_letters() {
        let e = object_store::Error::Generic {
            store: "S3",
            source: "ошибка ".repeat(100).into(),
        };
        assert!(short(&e).ends_with('…'));
    }
}
