//! Devices: list, read, add, change and delete. See `freebv_api::device`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use freebv_api::device::{
    self, DeviceInfo, DeviceList, DeviceQuery, DeviceSummary, Id, SaveDevice, Visibility,
};
use freebv_api::group::DeviceShare;
use freebv_api::perm::builtin;
use freebv_api::settings::{AllowedContent, Settings};
use freebv_api::ErrorCode;

use crate::app::{AppState, MaybeUser, User};
use crate::db::{self, DeviceRow};
use crate::error::{AppError, AppResult};

const DEFAULT_LIST: u32 = 50;

/// Who is reading: a user with `content.read`, or `None` for someone not
/// signed in on a public server that allows anonymous reading.
pub async fn reader(st: &AppState, u: Option<User>) -> AppResult<Option<User>> {
    match u {
        Some(u) => {
            u.require(builtin::READ)?;
            Ok(Some(u))
        }
        None => {
            let s = st.db.run(|c| db::settings(c)).await?;
            if anonymous_ok(&s) {
                Ok(None)
            } else {
                Err(AppError::unauthenticated())
            }
        }
    }
}

pub fn anonymous_ok(s: &Settings) -> bool {
    s.join_mode.is_public() && s.anonymous_read
}

pub(crate) fn is_owner(u: Option<&User>, row: &DeviceRow) -> bool {
    matches!((u, &row.owner_id), (Some(u), Some(o)) if u.id() == o)
}

pub(crate) fn can_see(u: Option<&User>, row: &DeviceRow) -> bool {
    row.visibility != Visibility::Private || is_owner(u, row) || row.shared.is_some()
}

/// The owner, moderators (not for private devices) and members of a group
/// it is shared with for editing.
fn can_edit(u: &User, row: &DeviceRow) -> bool {
    can_delete(u, row) || row.shared == Some(true)
}

/// Deleting and changing visibility stay with the owner and moderators.
pub(crate) fn can_delete(u: &User, row: &DeviceRow) -> bool {
    is_owner(Some(u), row) || (u.can(builtin::MODERATE) && row.visibility != Visibility::Private)
}

fn info(u: Option<&User>, row: DeviceRow, shares: Vec<DeviceShare>) -> DeviceInfo {
    let can_edit = u.is_some_and(|u| can_edit(u, &row));
    DeviceInfo {
        device: row.device,
        visibility: row.visibility,
        owner: row.owner_name,
        can_edit,
        shares,
        contributors: Vec::new(),
        public_records: 0,
    }
}

/// The groups a device is shared with, for its owner.
async fn shares_for(
    st: &AppState,
    u: Option<&User>,
    row: &DeviceRow,
) -> AppResult<Vec<DeviceShare>> {
    if !is_owner(u, row) {
        return Ok(Vec::new());
    }
    let id = row.device.id.to_string();
    let v = st.db.run(move |c| db::device_shares(c, &id)).await?;
    Ok(v.into_iter()
        .map(|(group, group_name, can_edit)| DeviceShare {
            group,
            group_name,
            can_edit,
        })
        .collect())
}

/// Ids are ULIDs; anything else can't exist.
pub(crate) fn parse_id(s: &str) -> AppResult<String> {
    s.parse::<Id>()
        .map(|i| i.to_string())
        .map_err(|_| AppError::not_found())
}

pub(crate) async fn load(
    st: &AppState,
    id: String,
    viewer: Option<&User>,
) -> AppResult<Option<DeviceRow>> {
    let viewer = viewer.map(|u| u.id().to_owned());
    Ok(st
        .db
        .run(move |c| db::device_for(c, &id, viewer.as_deref()))
        .await?)
}

pub async fn list(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Query(q): Query<DeviceQuery>,
) -> AppResult<Json<DeviceList>> {
    let u = reader(&st, u).await?;
    if q.mine && u.is_none() {
        return Err(AppError::unauthenticated());
    }
    let words: Vec<String> =
        q.q.as_deref()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
    if words.len() > 8 || words.iter().any(|w| w.chars().count() > 64) {
        return Err(AppError::bad("search: at most 8 words of 64 characters"));
    }
    let after = match q.cursor.as_deref() {
        None => None,
        Some(c) => {
            let (t, id) = c
                .split_once(':')
                .ok_or_else(|| AppError::bad("bad cursor"))?;
            let t: i64 = t.parse().map_err(|_| AppError::bad("bad cursor"))?;
            let id = id
                .parse::<Id>()
                .map_err(|_| AppError::bad("bad cursor"))?
                .to_string();
            Some((t, id))
        }
    };
    let limit = q.limit.unwrap_or(DEFAULT_LIST).clamp(1, device::MAX_LIST);
    let viewer = u.as_ref().map(|u| u.id().to_owned());
    let mine = q.mine;
    let mut rows = st
        .db
        .run(move |c| db::list_devices(c, viewer.as_deref(), mine, &words, after, limit + 1))
        .await?;
    let next = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last()
            .map(|r| format!("{}:{}", r.device.meta.updated_ms, r.device.id))
    } else {
        None
    };
    Ok(Json(DeviceList {
        devices: rows
            .iter()
            .map(|r| DeviceSummary::of(&r.device, r.visibility, &r.owner_name))
            .collect(),
        next,
    }))
}

pub async fn get(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Path(id): Path<String>,
) -> AppResult<Json<DeviceInfo>> {
    let u = reader(&st, u).await?;
    let row = load(&st, parse_id(&id)?, u.as_ref())
        .await?
        .filter(|r| can_see(u.as_ref(), r))
        .ok_or_else(AppError::not_found)?;
    let shares = shares_for(&st, u.as_ref(), &row).await?;
    let id = row.device.id.to_string();
    let (contributors, public_records) = st
        .db
        .run(move |c| {
            Ok((
                crate::submissions_db::contributors(c, &id)?,
                crate::submissions_db::record_count(c, &id)?,
            ))
        })
        .await?;
    let mut info = info(u.as_ref(), row, shares);
    info.contributors = contributors;
    info.public_records = public_records;
    Ok(Json(info))
}

/// Checks a device about to be saved by `u` and fills in what the server
/// decides: file sizes, author, times.
async fn prepare(
    st: &AppState,
    u: &User,
    req: &mut SaveDevice,
    old: Option<&DeviceRow>,
) -> AppResult<()> {
    if req.visibility == Visibility::Private {
        u.require(builtin::PRIVATE_FILES)?;
    } else {
        u.require(builtin::UPLOAD)?;
    }
    device::validate(&req.device).map_err(AppError::bad)?;
    let uid = u.id().to_owned();
    let hashes: Vec<_> = req.device.files.iter().map(|f| f.blob).collect();
    let old_files: Vec<_> = old
        .map(|o| o.device.files.iter().map(|f| f.blob).collect())
        .unwrap_or_default();
    let (settings, sizes, blocked) = st
        .db
        .run(move |c| {
            let mut sizes = Vec::with_capacity(hashes.len());
            for h in &hashes {
                let readable = old_files.contains(h) || db::can_read_blob(c, h, &uid)?;
                let row = if readable { db::blob(c, h)? } else { None };
                sizes.push(row.map(|r| r.size));
            }
            Ok((db::settings(c)?, sizes, db::first_blocked(c, &hashes)?))
        })
        .await?;
    if let Some(h) = blocked {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            format!("file {h} is blocked on this server"),
        ));
    }
    if req.visibility == Visibility::Private && !settings.private_files_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "this server does not keep private files",
        ));
    }
    let open_only = settings.allowed_content == AllowedContent::OpenLicencesOnly
        && req.visibility != Visibility::Private;
    for (f, size) in req.device.files.iter_mut().zip(sizes) {
        // Same answer for "not uploaded" and "not yours".
        let Some(size) = size else {
            return Err(AppError::bad(format!(
                "file {} ({}) is not on the server; upload it first",
                f.name, f.blob
            )));
        };
        f.size = size;
        if open_only && !f.licence.is_open() {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "this server only takes openly licensed files; {} is {}",
                    f.name,
                    f.licence.label()
                ),
            ));
        }
    }
    let now = freebv_api::freebv_proto::now_ms();
    let meta = &mut req.device.meta;
    match old {
        Some(o) => {
            meta.author = o.owner_name.clone();
            meta.created_ms = o.device.meta.created_ms;
            meta.updated_ms = now.max(o.device.meta.updated_ms + 1);
        }
        None => {
            meta.author = u.row.username.clone();
            meta.created_ms = now;
            meta.updated_ms = now;
        }
    }
    meta.deleted_ms = None;
    Ok(())
}

fn no_private_space() -> AppError {
    AppError::new(
        ErrorCode::QuotaExceeded,
        "not enough private space left for this device's files",
    )
}

pub async fn create(
    State(st): State<AppState>,
    u: User,
    Json(mut req): Json<SaveDevice>,
) -> AppResult<(StatusCode, Json<DeviceInfo>)> {
    prepare(&st, &u, &mut req, None).await?;
    let uid = u.id().to_owned();
    let id = req.device.id.to_string();
    let detail = format!("{} ({})", req.device.name, req.visibility.as_str());
    let saved = req.clone();
    st.db
        .run(move |c| {
            // The insert and the check share one connection; SQLite's
            // primary key makes a race end in an error, not a double.
            if db::device(c, &id)?.is_some() {
                return Ok(Err(AppError::new(
                    ErrorCode::Conflict,
                    "a device with this id is already on the server",
                )));
            }
            if !db::put_device_if_space(c, &saved.device, saved.visibility, Some(&uid))? {
                return Ok(Err(no_private_space()));
            }
            db::queue_device(c, &saved.device)?;
            db::audit(c, Some(&uid), "device.create", &id, &detail)?;
            Ok(Ok(()))
        })
        .await??;
    st.index_wake.notify_one();
    let row = DeviceRow {
        device: req.device,
        visibility: req.visibility,
        owner_id: Some(u.id().to_owned()),
        owner_name: u.row.username.clone(),
        shared: None,
    };
    Ok((StatusCode::CREATED, Json(info(Some(&u), row, Vec::new()))))
}

pub async fn update(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(mut req): Json<SaveDevice>,
) -> AppResult<Json<DeviceInfo>> {
    let id = parse_id(&id)?;
    if req.device.id.to_string() != id {
        return Err(AppError::bad("the device id does not match the address"));
    }
    u.require(builtin::READ)?;
    let old = load(&st, id.clone(), Some(&u))
        .await?
        .filter(|r| can_see(Some(&u), r))
        .ok_or_else(AppError::not_found)?;
    if !can_edit(&u, &old) {
        return Err(AppError::forbidden());
    }
    if req.visibility != old.visibility && !can_delete(&u, &old) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "only the owner can change who sees this device",
        ));
    }
    prepare(&st, &u, &mut req, Some(&old)).await?;
    let uid = u.id().to_owned();
    let owner = old.owner_id.clone();
    let detail = format!(
        "{} ({} -> {})",
        req.device.name,
        old.visibility.as_str(),
        req.visibility.as_str()
    );
    let saved = req.clone();
    st.db
        .run(move |c| {
            if !db::put_device_if_space(c, &saved.device, saved.visibility, owner.as_deref())? {
                return Ok(Err(no_private_space()));
            }
            db::queue_device(c, &saved.device)?;
            db::audit(c, Some(&uid), "device.update", &id, &detail)?;
            Ok(Ok(()))
        })
        .await??;
    st.index_wake.notify_one();
    let row = DeviceRow {
        device: req.device,
        visibility: req.visibility,
        owner_id: old.owner_id,
        owner_name: old.owner_name,
        shared: old.shared,
    };
    let shares = shares_for(&st, Some(&u), &row).await?;
    Ok(Json(info(Some(&u), row, shares)))
}

pub async fn delete(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let id = parse_id(&id)?;
    u.require(builtin::READ)?;
    let old = load(&st, id.clone(), Some(&u))
        .await?
        .filter(|r| can_see(Some(&u), r))
        .ok_or_else(AppError::not_found)?;
    if !can_delete(&u, &old) {
        return Err(AppError::forbidden());
    }
    let uid = u.id().to_owned();
    let name = old.device.name;
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            // Rewards for what was published into it go with it.
            crate::ai::store::reverse_for_device(&tx, &id, &uid)?;
            db::delete_device(&tx, &id)?;
            db::queue_device_id(&tx, &id)?;
            db::audit(&tx, Some(&uid), "device.delete", &id, &name)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    st.index_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

/// Bytes of file summaries one search reads to show what matched.
const SEARCH_READS: usize = 32 << 20;

/// `GET /api/v1/search`.
pub async fn search(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Query(q): Query<freebv_api::search::SearchQuery>,
) -> AppResult<Json<freebv_api::search::SearchResults>> {
    use freebv_api::search::{SearchHit, SearchResults, TextMatch, MAX_HITS};
    let u = reader(&st, u).await?;
    if q.q.chars().count() > 200 {
        return Err(AppError::bad("search: at most 200 characters"));
    }
    let limit = q.limit.unwrap_or(20).clamp(1, MAX_HITS) as usize;
    let viewer = u.as_ref().map(|u| u.id().to_owned());
    let v1 = viewer.clone();
    let groups = st
        .db
        .run(move |c| match v1 {
            Some(v) => db::group_ids_of(c, &v),
            None => Ok(Vec::new()),
        })
        .await?;
    let search = st.search.clone();
    let text = q.q.clone();
    let v2 = viewer.clone();
    let found =
        tokio::task::spawn_blocking(move || search.search(&text, v2.as_deref(), &groups, limit))
            .await
            .map_err(|_| AppError::internal())?
            .map_err(|e| {
                tracing::error!("{e}");
                AppError::internal()
            })?;
    let words = crate::search::words(&q.q);
    let (hits, pending) = st
        .db
        .run(move |c| {
            let mut hits = Vec::new();
            // For showing what matched; the hits themselves come from the
            // index.
            let mut left = SEARCH_READS;
            for (score, id) in found {
                // The index may lag behind: check again.
                let Some(row) = db::device_for(c, &id, viewer.as_deref())? else {
                    continue;
                };
                let visible = row.visibility == Visibility::Public
                    || (viewer.is_some() && row.owner_id == viewer)
                    || row.shared.is_some();
                if !visible {
                    continue;
                }
                let mut hit = SearchHit {
                    device: DeviceSummary::of(&row.device, row.visibility, &row.owner_name),
                    score,
                    parts: Vec::new(),
                    values: Vec::new(),
                    nets: Vec::new(),
                    text: Vec::new(),
                };
                for f in &row.device.files {
                    let Some(s) = db::extract_summary(c, &f.blob, &mut left)? else {
                        continue;
                    };
                    let room = |v: &Vec<String>| 8usize.saturating_sub(v.len());
                    hit.parts
                        .extend(crate::search::matching(&s.parts, &words, room(&hit.parts)));
                    hit.values.extend(crate::search::matching(
                        &s.values,
                        &words,
                        room(&hit.values),
                    ));
                    hit.nets
                        .extend(crate::search::matching(&s.nets, &words, room(&hit.nets)));
                    if hit.text.len() < 3 {
                        if let Some(sn) = crate::search::snippet(&s.text, &words) {
                            hit.text.push(TextMatch {
                                file: f.name.clone(),
                                snippet: sn,
                            });
                        }
                    }
                }
                hits.push(hit);
            }
            Ok((hits, db::pending_extract_count(c)?))
        })
        .await?;
    Ok(Json(SearchResults { hits, pending }))
}

/// `GET /api/v1/search/notes`: community notes, only those published with
/// public devices.
pub async fn search_notes(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Query(q): Query<freebv_api::search::NoteQuery>,
) -> AppResult<Json<freebv_api::search::NoteResults>> {
    use freebv_api::search::{NoteHit, NoteResults, MAX_NOTES, MAX_NOTE_TEXT};
    use freebv_api::sync::SyncRecord;
    reader(&st, u).await?;
    if q.q.chars().count() > 200 {
        return Err(AppError::bad("search: at most 200 characters"));
    }
    let limit = q.limit.unwrap_or(10).clamp(1, MAX_NOTES) as usize;
    let search = st.search.clone();
    let board = q.board;
    let found = tokio::task::spawn_blocking(move || {
        let hex = q.board.map(|b| b.to_string());
        search.notes(&q.q, hex.as_deref(), q.board_only, limit)
    })
    .await
    .map_err(|_| AppError::internal())?
    .map_err(|e| {
        tracing::error!("{e}");
        AppError::internal()
    })?;
    let notes = st
        .db
        .run(move |c| {
            let mut notes = Vec::new();
            for (dev, id) in found {
                // The index holds only public devices' notes but may lag
                // behind: check again.
                let Some(row) = db::device(c, &dev)? else {
                    continue;
                };
                if row.visibility != Visibility::Public {
                    continue;
                }
                let Some((on, body, author)) = crate::submissions_db::note(c, &dev, &id)? else {
                    continue;
                };
                let SyncRecord::Note(n) = crate::sync::parse_row("note", &body)? else {
                    continue;
                };
                if n.meta.deleted_ms.is_some() {
                    continue;
                }
                let mut text = n.text;
                if let Some((at, _)) = text.char_indices().nth(MAX_NOTE_TEXT) {
                    text.truncate(at);
                    text.push('…');
                }
                notes.push(NoteHit {
                    device: row.device.id,
                    device_name: row.device.name,
                    board_number: row.device.board_number,
                    board: on,
                    same_board: board == Some(on),
                    note: n.id,
                    target: n.target,
                    text,
                    author,
                    updated_ms: n.meta.updated_ms,
                    photos: n.photos.len() as u32,
                });
            }
            Ok(notes)
        })
        .await?;
    Ok(Json(NoteResults { notes }))
}

/// `PUT /devices/{id}/shares/{group}`: the owner shares a device with a
/// group they are in.
pub async fn share(
    State(st): State<AppState>,
    u: User,
    Path((id, group)): Path<(String, String)>,
    Json(req): Json<freebv_api::group::ShareUpdate>,
) -> AppResult<StatusCode> {
    let id = parse_id(&id)?;
    u.require(builtin::READ)?;
    let row = load(&st, id.clone(), Some(&u))
        .await?
        .filter(|r| can_see(Some(&u), r))
        .ok_or_else(AppError::not_found)?;
    if !is_owner(Some(&u), &row) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "only the owner can share this device",
        ));
    }
    let uid = u.id().to_owned();
    let ok = st
        .db
        .run(move |c| {
            if db::membership(c, &group, &uid)?.is_none() {
                return Ok(false);
            }
            db::set_share(c, &id, &group, req.can_edit)?;
            db::queue_device_id(c, &id)?;
            let what = if req.can_edit { "edit" } else { "view" };
            db::audit(
                c,
                Some(&uid),
                "device.share",
                &id,
                &format!("group {group}, {what}"),
            )?;
            Ok(true)
        })
        .await?;
    if !ok {
        // Same answer for "no such group" and "not yours".
        return Err(AppError::not_found());
    }
    st.index_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /devices/{id}/shares/{group}`.
pub async fn unshare(
    State(st): State<AppState>,
    u: User,
    Path((id, group)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    let id = parse_id(&id)?;
    u.require(builtin::READ)?;
    let row = load(&st, id.clone(), Some(&u))
        .await?
        .filter(|r| can_see(Some(&u), r))
        .ok_or_else(AppError::not_found)?;
    if !is_owner(Some(&u), &row) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "only the owner can change sharing",
        ));
    }
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            if db::remove_share(c, &id, &group)? {
                db::queue_device_id(c, &id)?;
                db::audit(
                    c,
                    Some(&uid),
                    "device.unshare",
                    &id,
                    &format!("group {group}"),
                )?;
            }
            Ok(())
        })
        .await?;
    st.index_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}
