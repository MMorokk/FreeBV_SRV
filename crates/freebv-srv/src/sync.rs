//! Notes and readings sync. See `freebv_api::sync`.
//!
//! Records are merged one by one with the same rule the app uses (last
//! writer wins, tombstones for deletes), so the server never needs to
//! understand a conflict: it keeps the winning copy and hands out changes
//! in the order they were stored.

use axum::extract::{Query, State};
use axum::Json;
use freebv_api::freebv_proto::{ext_key, MAX_EXT_BYTES};
use freebv_api::perm::builtin;
use freebv_api::sync::{
    SyncItem, SyncPage, SyncPush, SyncPushed, SyncQuery, SyncRecord, MAX_ITEMS, MAX_RECORD_BYTES,
};
use freebv_api::ErrorCode;

use crate::app::{AppState, User};
use crate::db;
use crate::error::{AppError, AppResult};

/// Default records per page.
const DEFAULT_PAGE: u32 = 500;
/// A page stops growing past this many bytes of records.
const PAGE_BYTES: usize = 4 << 20;
/// Later than the year 9999 is not a real time.
const MAX_TIME_MS: u64 = 253_402_300_799_999;

/// Checks the user may keep records here; returns their limit in bytes.
async fn allowed(st: &AppState, u: &User) -> AppResult<u64> {
    u.require(builtin::PRIVATE_NOTES)?;
    let s = st.db.run(|c| db::settings(c)).await?;
    if !s.private_notes_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "this server does not keep private notes and readings",
        ));
    }
    Ok(u.row.private_notes_quota.unwrap_or(s.private_notes_quota))
}

pub(crate) fn parse_row(kind: &str, body: &str) -> Result<SyncRecord, db::DbError> {
    let v = serde_json::json!({ "kind": kind, "record": serde_json::from_str::<serde_json::Value>(body).map_err(|e| db::DbError::Corrupt(e.to_string()))? });
    serde_json::from_value(v).map_err(|e| db::DbError::Corrupt(e.to_string()))
}

/// A checked record ready to store.
pub struct Incoming {
    pub(crate) id: String,
    pub(crate) item: SyncItem,
    pub(crate) body: String,
}

impl Incoming {
    pub fn item(&self) -> &SyncItem {
        &self.item
    }
}

/// Checks one pushed record: times in range, size within the limit.
pub fn check(item: SyncItem) -> AppResult<Incoming> {
    let r = &item.record;
    let id = r.id().to_string();
    let m = r.meta();
    if m.updated_ms > MAX_TIME_MS
        || m.created_ms > MAX_TIME_MS
        || m.deleted_ms.is_some_and(|d| d > MAX_TIME_MS)
    {
        return Err(AppError::bad(format!("record {id}: time out of range")));
    }
    if let SyncRecord::Note(n) = r {
        check_ext(&id, &n.ext)?;
    }
    let body = match r {
        SyncRecord::Note(x) => serde_json::to_string(x),
        SyncRecord::Set(x) => serde_json::to_string(x),
        SyncRecord::Reading(x) => serde_json::to_string(x),
    }
    .map_err(|e| AppError::bad(e.to_string()))?;
    if body.len() > MAX_RECORD_BYTES {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            format!("record {id} is over {MAX_RECORD_BYTES} bytes"),
        ));
    }
    Ok(Incoming { id, item, body })
}

/// Plugin data on a note is kept exactly as sent, but only up to
/// [`MAX_EXT_BYTES`] of JSON and only under `plugin:<id>/<key>` keys, the
/// same rule the app applies.
fn check_ext(
    id: &str,
    ext: &std::collections::BTreeMap<String, serde_json::Value>,
) -> AppResult<()> {
    if ext.is_empty() {
        return Ok(());
    }
    let size = serde_json::to_vec(ext).map_or(usize::MAX, |v| v.len());
    if size > MAX_EXT_BYTES {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            format!("note {id}: plugin data is over {MAX_EXT_BYTES} bytes"),
        ));
    }
    let key_ok = |k: &str| {
        k.strip_prefix("plugin:")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(p, key)| ext_key(p, key).is_ok_and(|full| full == k))
    };
    if let Some(bad) = ext.keys().find(|k| !key_ok(k)) {
        return Err(AppError::bad(format!(
            "note {id}: plugin data key {bad:?} is not plugin:<id>/<key>"
        )));
    }
    Ok(())
}

/// `POST /sync`: stores the records that are newer than the server's copy.
pub async fn push(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<SyncPush>,
) -> AppResult<Json<SyncPushed>> {
    let quota = allowed(&st, &u).await?;
    if req.items.len() > MAX_ITEMS {
        return Err(AppError::bad(format!("at most {MAX_ITEMS} records a push")));
    }
    let incoming = req
        .items
        .into_iter()
        .map(check)
        .collect::<AppResult<Vec<_>>>()?;
    let owner = u.id().to_owned();
    let res = st
        .db
        .run(move |c| store(c, &owner, incoming, quota))
        .await?;
    match res {
        Ok((stored, used)) => Ok(Json(SyncPushed {
            stored,
            used,
            quota,
        })),
        Err(Refused::Quota) => Err(AppError::new(
            ErrorCode::QuotaExceeded,
            "not enough space left for notes and readings",
        )),
        Err(Refused::Bad(e)) => Err(AppError::bad(e)),
    }
}

/// Why a push was refused as a whole.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Quota,
    Bad(String),
}

/// Stores, in one transaction, the records newer than the owner's copies.
/// Returns how many were stored and the owner's bytes used.
pub fn store(
    c: &mut rusqlite::Connection,
    owner: &str,
    incoming: Vec<Incoming>,
    quota: u64,
) -> Result<Result<(u32, u64), Refused>, db::DbError> {
    let tx = c.transaction()?;
    // Photos must be files this user can already read.
    for i in &incoming {
        if let SyncRecord::Note(n) = &i.item.record {
            if n.meta.is_deleted() {
                continue;
            }
            for p in &n.photos {
                if !db::can_read_blob(&tx, &p.blob, owner)? {
                    return Ok(Err(Refused::Bad(format!(
                        "photo {} of note {} is not on the server; upload it first",
                        p.blob, i.id
                    ))));
                }
            }
        }
    }
    let mut used = db::records_used(&tx, owner)?;
    let mut stored = 0u32;
    for i in incoming {
        let kind = i.item.record.kind();
        let old = db::record(&tx, owner, &i.id)?;
        let old_len = match &old {
            Some((k, _)) if k != kind => {
                return Ok(Err(Refused::Bad(format!(
                    "record {} is already a {k}",
                    i.id
                ))));
            }
            Some((k, body)) => {
                let cur = parse_row(k, body)?;
                if i.item.record.newer(&cur) != std::cmp::Ordering::Greater {
                    continue;
                }
                body.len() as u64
            }
            None => 0,
        };
        let new_used = used - old_len + i.body.len() as u64;
        // A delete is always taken, even over the limit.
        if new_used > used && new_used > quota && !i.item.record.is_deleted() {
            return Ok(Err(Refused::Quota));
        }
        db::put_record(
            &tx,
            owner,
            &i.id,
            &i.item.board,
            kind,
            &i.body,
            i.item.record.meta().updated_ms,
        )?;
        used = new_used;
        stored += 1;
    }
    tx.commit()?;
    Ok(Ok((stored, used)))
}

/// `GET /sync?since=`: the user's records changed after `since`.
pub async fn pull(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<SyncQuery>,
) -> AppResult<Json<SyncPage>> {
    allowed(&st, &u).await?;
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_ITEMS as u32) as usize;
    let owner = u.id().to_owned();
    let since = q.since;
    let rows = st
        .db
        .run(move |c| db::records_since(c, &owner, since, limit + 1))
        .await?;
    let mut page = SyncPage {
        items: Vec::with_capacity(rows.len().min(limit)),
        cursor: since,
        more: rows.len() > limit,
    };
    let mut bytes = 0;
    for r in rows.into_iter().take(limit) {
        if bytes >= PAGE_BYTES {
            page.more = true;
            break;
        }
        bytes += r.body.len();
        let record = parse_row(&r.kind, &r.body)?;
        page.items.push(SyncItem {
            board: r.board,
            record,
        });
        page.cursor = r.seq;
    }
    Ok(Json(page))
}
