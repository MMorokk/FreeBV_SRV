//! Blocking files by hash. See `freebv_api::moderation`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use freebv_api::moderation::{BlockRequest, Blocked, BlockedFile, MAX_REASON};
use freebv_api::perm::builtin;
use freebv_api::BlobHash;
use rusqlite::{params, Connection, OptionalExtension};

use crate::app::{AppState, User};
use crate::db::{self, DbError};
use crate::error::{AppError, AppResult};

fn hash_of(b: Vec<u8>) -> Result<BlobHash, DbError> {
    let b: [u8; 32] = b
        .try_into()
        .map_err(|_| DbError::Corrupt("blob hash".into()))?;
    Ok(BlobHash::from_bytes(b))
}

fn blocked_row(c: &Connection, hash: &BlobHash) -> Result<Option<BlockedFile>, DbError> {
    let row = c
        .query_row(
            "SELECT b.reason, COALESCE(u.username, ''), b.at FROM blocked_blobs b
             LEFT JOIN users u ON u.id = b.blocked_by WHERE b.hash = ?1",
            [hash.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row.map(|(reason, blocked_by, at)| BlockedFile {
        hash: *hash,
        reason,
        blocked_by,
        at,
    }))
}

/// Takes a file out of every device listing it (and out of public notes'
/// photos); returns the number of devices changed.
fn remove_everywhere(c: &mut Connection, hash: &BlobHash) -> Result<u32, DbError> {
    let ids: Vec<String> = {
        let mut st = c.prepare(
            "SELECT device_id FROM device_files WHERE hash = ?1
             UNION SELECT device_id FROM device_record_photos WHERE hash = ?1",
        )?;
        let v = st
            .query_map([hash.as_bytes().as_slice()], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        v
    };
    let tx = c.transaction()?;
    let mut n = 0;
    for id in &ids {
        let Some(mut row) = db::device(&tx, id)? else {
            continue;
        };
        let before = row.device.files.len();
        row.device.files.retain(|f| f.blob != *hash);
        if row.device.files.len() != before {
            row.device.meta.updated_ms =
                freebv_api::freebv_proto::now_ms().max(row.device.meta.updated_ms + 1);
            db::put_device_in(&tx, &row.device, row.visibility, row.owner_id.as_deref())?;
            db::queue_device(&tx, &row.device)?;
        }
        tx.execute(
            "DELETE FROM device_record_photos WHERE device_id = ?1 AND hash = ?2",
            params![id, hash.as_bytes().as_slice()],
        )?;
        n += 1;
    }
    tx.commit()?;
    Ok(n)
}

/// `GET /moderation/blocked`.
pub async fn list(State(st): State<AppState>, u: User) -> AppResult<Json<Vec<BlockedFile>>> {
    u.require(builtin::MODERATE)?;
    let v = st
        .db
        .run(|c| {
            let mut s = c.prepare(
                "SELECT b.hash, b.reason, COALESCE(u.username, ''), b.at FROM blocked_blobs b
                 LEFT JOIN users u ON u.id = b.blocked_by ORDER BY b.at DESC LIMIT 1000",
            )?;
            let rows = s
                .query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(|(h, reason, blocked_by, at)| {
                    Ok(BlockedFile {
                        hash: hash_of(h)?,
                        reason,
                        blocked_by,
                        at,
                    })
                })
                .collect::<Result<Vec<_>, DbError>>()
        })
        .await?;
    Ok(Json(v))
}

/// `POST /moderation/blocked`.
pub async fn block(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<BlockRequest>,
) -> AppResult<(StatusCode, Json<Blocked>)> {
    u.require(builtin::MODERATE)?;
    let reason = req.reason.trim().to_owned();
    if reason.is_empty()
        || reason.chars().count() > MAX_REASON
        || reason.chars().any(char::is_control)
    {
        return Err(AppError::bad(format!(
            "give a reason of 1 to {MAX_REASON} characters"
        )));
    }
    let uid = u.id().to_owned();
    let hash = req.hash;
    let (file, devices_changed) = st
        .db
        .run(move |c| {
            c.execute(
                "INSERT INTO blocked_blobs (hash, reason, blocked_by, at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(hash) DO UPDATE SET reason = ?2, blocked_by = ?3",
                params![hash.as_bytes().as_slice(), reason, uid, db::now()],
            )?;
            let n = if req.remove_from_devices {
                remove_everywhere(c, &hash)?
            } else {
                0
            };
            db::audit(
                c,
                Some(&uid),
                "moderation.block",
                &hash.to_string(),
                &format!("{reason} ({n} devices changed)"),
            )?;
            Ok((blocked_row(c, &hash)?.ok_or(DbError::Join)?, n))
        })
        .await?;
    st.index_wake.notify_one();
    Ok((
        StatusCode::CREATED,
        Json(Blocked {
            file,
            devices_changed,
        }),
    ))
}

/// `DELETE /moderation/blocked/{hash}`.
pub async fn unblock(
    State(st): State<AppState>,
    u: User,
    Path(hash): Path<String>,
) -> AppResult<StatusCode> {
    u.require(builtin::MODERATE)?;
    let hash: BlobHash = hash.parse().map_err(|_| AppError::not_found())?;
    let uid = u.id().to_owned();
    let gone = st
        .db
        .run(move |c| {
            let n = c.execute(
                "DELETE FROM blocked_blobs WHERE hash = ?1",
                [hash.as_bytes().as_slice()],
            )?;
            if n > 0 {
                db::audit(c, Some(&uid), "moderation.unblock", &hash.to_string(), "")?;
            }
            Ok(n > 0)
        })
        .await?;
    if gone {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::not_found())
    }
}
