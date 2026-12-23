//! Submissions and their review. See `freebv_api::submission`.

use std::collections::HashSet;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use freebv_api::device::{self, Device, DeviceFile, FileKind, Id, Visibility, MAX_TAGS};
use freebv_api::perm::builtin;
use freebv_api::settings::{AllowedContent, Settings};
use freebv_api::submission::{
    self, DeviceRecords, FileCheck, PublicRecord, Review, ReviewAction, Submission, SubmissionList,
    SubmissionQuery, SubmissionState, SubmissionSummary, SubmitRequest, MAX_LIST,
};
use freebv_api::sync::{SyncItem, SyncRecord};
use freebv_api::{BlobHash, ErrorCode};
use rusqlite::Connection;

use crate::ai::store::Quote;
use crate::app::{AppState, MaybeUser, User};
use crate::db::{self, DbError, DeviceRow};
use crate::devices::{can_delete, can_see, load, parse_id, reader};
use crate::error::{AppError, AppResult};
use crate::submissions_db::{self as sdb, Content, PutRecord, SubRow};

const DEFAULT_LIST: u32 = 50;

/// A request that passed the checks that need no database.
struct Checked {
    req: SubmitRequest,
    /// Body of each record, in order, as stored.
    bodies: Vec<String>,
}

fn precheck(u: &User, req: SubmitRequest) -> AppResult<Checked> {
    u.require(builtin::SUBMIT)?;
    submission::validate(&req).map_err(AppError::bad)?;
    let mut bodies = Vec::with_capacity(req.records.len());
    let mut ids = HashSet::new();
    for item in &req.records {
        let inc = crate::sync::check(item.clone())?;
        if !ids.insert(inc.id.clone()) {
            return Err(AppError::bad(format!("record {} is listed twice", inc.id)));
        }
        bodies.push(inc.body);
    }
    Ok(Checked { req, bodies })
}

fn photos(item: &SyncItem) -> Vec<BlobHash> {
    match &item.record {
        SyncRecord::Note(n) => n.photos.iter().map(|p| p.blob).collect(),
        _ => Vec::new(),
    }
}

/// Licence filter for files about to become public.
fn licence_ok(s: &Settings, files: &[DeviceFile]) -> Result<(), String> {
    if s.allowed_content != AllowedContent::OpenLicencesOnly {
        return Ok(());
    }
    match files.iter().find(|f| !f.licence.is_open()) {
        Some(f) => Err(format!(
            "this server only takes openly licensed files; {} is {}",
            f.name,
            f.licence.label()
        )),
        None => Ok(()),
    }
}

/// Why a submission can't be stored, as the reply to send.
enum Refuse {
    Bad(String),
    Forbidden(String),
    NotFound,
    TooMany,
    Changed,
}

impl From<Refuse> for AppError {
    fn from(r: Refuse) -> Self {
        match r {
            Refuse::Bad(m) => AppError::bad(m),
            Refuse::Forbidden(m) => AppError::new(ErrorCode::Forbidden, m),
            Refuse::NotFound => AppError::not_found(),
            Refuse::Changed => AppError::new(
                ErrorCode::Conflict,
                "the submission changed since you opened it; look at it again",
            ),
            Refuse::TooMany => AppError::new(
                ErrorCode::RateLimited,
                "too many submissions waiting; wait for a review or withdraw one",
            ),
        }
    }
}

/// Name shown in lists, total file size, every file and photo it names.
type Resolved = (String, u64, Vec<BlobHash>);

/// Checks a submission against the database and fills in what the server
/// decides (file sizes, author). `previous` is the submission being
/// changed: its files stay usable even if staged references were dropped.
fn resolve(
    c: &Connection,
    u: &UserInfo,
    req: &mut SubmitRequest,
    previous: Option<&str>,
) -> Result<Result<Resolved, Refuse>, DbError> {
    let settings = db::settings(c)?;
    let mut boards: HashSet<BlobHash> = HashSet::new();
    let mut name = req.device.name.clone();
    if let Some(t) = req.target {
        let Some(row) = db::device(c, &t.to_string())? else {
            return Ok(Err(Refuse::NotFound));
        };
        // Only public devices take submissions; others don't exist to the
        // sender.
        if row.visibility != Visibility::Public {
            return Ok(Err(Refuse::NotFound));
        }
        boards.extend(row.device.boardviews().map(|f| f.blob));
        name = row.device.name.clone();
    }
    let readable = |h: &BlobHash| -> Result<bool, DbError> {
        Ok(db::can_read_blob(c, h, &u.id)?
            || match previous {
                Some(p) => sdb::names_blob(c, p, h)?,
                None => false,
            })
    };
    let mut size = 0u64;
    let mut hashes = Vec::new();
    for f in req.device.files.iter_mut() {
        let row = if readable(&f.blob)? {
            db::blob(c, &f.blob)?
        } else {
            None
        };
        let Some(row) = row else {
            return Ok(Err(Refuse::Bad(format!(
                "file {} ({}) is not on the server; upload it first",
                f.name, f.blob
            ))));
        };
        f.size = row.size;
        size = size.saturating_add(row.size);
        hashes.push(f.blob);
        if f.kind == FileKind::Boardview {
            boards.insert(f.blob);
        }
    }
    if let Err(m) = licence_ok(&settings, &req.device.files) {
        return Ok(Err(Refuse::Forbidden(m)));
    }
    let mut photo_hashes = Vec::new();
    for item in &req.records {
        photo_hashes.extend(photos(item));
    }
    if let Some(h) = db::first_blocked(c, hashes.iter().chain(&photo_hashes))? {
        return Ok(Err(Refuse::Forbidden(format!(
            "file {h} is blocked on this server"
        ))));
    }
    for item in &req.records {
        if !boards.contains(&item.board) {
            return Ok(Err(Refuse::Bad(format!(
                "record {}: its board is not a boardview of this device",
                item.record.id()
            ))));
        }
        for p in photos(item) {
            if !readable(&p)? || db::blob(c, &p)?.is_none() {
                return Ok(Err(Refuse::Bad(format!(
                    "photo {p} is not on the server; upload it first"
                ))));
            }
            hashes.push(p);
        }
    }
    let now = freebv_api::freebv_proto::now_ms();
    let meta = &mut req.device.meta;
    meta.author = u.name.clone();
    meta.created_ms = now;
    meta.updated_ms = now;
    meta.deleted_ms = None;
    Ok(Ok((name, size, hashes)))
}

/// Who is acting, as plain data for database closures.
#[derive(Clone)]
struct UserInfo {
    id: String,
    name: String,
}

fn who(u: &User) -> UserInfo {
    UserInfo {
        id: u.id().to_owned(),
        name: u.row.username.clone(),
    }
}

fn file_checks(c: &Connection, r: &SubRow) -> Result<Vec<FileCheck>, DbError> {
    let mut v = Vec::new();
    for f in &r.req.device.files {
        if let Some((state, error)) = sdb::check(c, &f.blob)? {
            v.push(FileCheck {
                blob: f.blob,
                state,
                error,
            });
        }
    }
    Ok(v)
}

fn to_api(c: &Connection, r: SubRow) -> Result<Submission, DbError> {
    let checks = file_checks(c, &r)?;
    let target_name = match &r.target {
        Some(t) => db::device(c, t)?
            .filter(|d| d.visibility == Visibility::Public)
            .map(|d| d.device.name)
            .unwrap_or_default(),
        None => String::new(),
    };
    let id = |s: &str| s.parse::<Id>().map_err(|e| DbError::Corrupt(e.to_string()));
    Ok(Submission {
        id: id(&r.id)?,
        submitter: r.submitter,
        state: r.state,
        target: r.req.target,
        target_name,
        device: r.req.device,
        records: r.req.records,
        message: r.req.message,
        review_message: r.review_message,
        reviewer: r.reviewer,
        published: r.published.as_deref().map(id).transpose()?,
        created: r.created,
        updated: r.updated,
        checks,
        plugin_notes: crate::plugins::store::notes(c, &r.id)?
            .into_iter()
            .map(|(plugin, note)| freebv_api::submission::PluginNote { plugin, note })
            .collect(),
    })
}

fn summary(r: &SubRow) -> AppResult<SubmissionSummary> {
    Ok(SubmissionSummary {
        id: r.id.parse().map_err(|_| AppError::internal())?,
        submitter: r.submitter.clone(),
        state: r.state,
        target: r.req.target,
        name: r.name.clone(),
        files: r.files,
        records: r.records,
        size: r.size,
        created: r.created,
        updated: r.updated,
    })
}

/// The sender, or anyone who reviews.
fn may_read(u: &User, r: &SubRow) -> bool {
    r.submitter_id.as_deref() == Some(u.id()) || u.can(builtin::REVIEW)
}

async fn load_sub(st: &AppState, u: &User, id: &str) -> AppResult<SubRow> {
    let id = parse_id(id)?;
    st.db
        .run(move |c| sdb::get(c, &id))
        .await?
        .filter(|r| may_read(u, r))
        .ok_or_else(AppError::not_found)
}

/// Bytes of a submission's files as stored; the sender's own numbers mean
/// nothing yet.
async fn stored_size(st: &AppState, req: &SubmitRequest) -> AppResult<u64> {
    let hashes: Vec<BlobHash> = req.device.files.iter().map(|f| f.blob).collect();
    Ok(st
        .db
        .run(move |c| {
            let mut n = 0u64;
            for h in &hashes {
                n = n.saturating_add(db::blob(c, h)?.map_or(0, |b| b.size));
            }
            Ok(n)
        })
        .await?)
}

/// What plugins say a submission earns in AI credits, if any has a say.
/// Asked before the approval's transaction: a plugin may write to its own
/// store, which would wait for that transaction to end.
async fn plugin_reward(
    st: &AppState,
    sub_id: &str,
    submitter: &str,
    req: &SubmitRequest,
) -> AppResult<Option<Quote>> {
    if !st.plugins.handles("ai.reward") {
        return Ok(None);
    }
    let settings = st.db.run(|c| crate::ai::store::settings(c)).await?;
    if !settings.enabled {
        return Ok(None);
    }
    let live = || req.records.iter().filter(|i| !i.record.is_deleted());
    let notes: Vec<_> = live()
        .filter_map(|i| match &i.record {
            SyncRecord::Note(n) => Some(n.text.chars().count() as u64),
            _ => None,
        })
        .collect();
    let r = freebv_plugin_host::server::ai::RewardRequest {
        submission: sub_id.to_owned(),
        name: req.device.name.clone(),
        submitter: submitter.to_owned(),
        existing_device: req.target.is_some(),
        files: req.device.files.len() as u32,
        notes: notes.len() as u32,
        note_chars: notes.iter().sum(),
        reading_sets: live()
            .filter(|i| matches!(i.record, SyncRecord::Set(_)))
            .count() as u32,
        size: stored_size(st, req).await?,
        credits: crate::ai::store::reward_for(req, &settings),
    };
    let st2 = st.clone();
    let (credits, why) = tokio::task::spawn_blocking(move || st2.plugins.reward(r))
        .await
        .map_err(|_| AppError::internal())?;
    Ok(Some(Quote { credits, why }))
}

/// What the server's plugins say about a submission, by plugin id.
async fn plugin_review(
    st: &AppState,
    me: &UserInfo,
    sub_id: &str,
    req: &SubmitRequest,
) -> AppResult<Vec<(String, String)>> {
    if !st.plugins.handles("submission.review") {
        return Ok(Vec::new());
    }
    let size = stored_size(st, req).await?;
    let s = freebv_plugin_host::server::wit::Submission {
        id: sub_id.to_owned(),
        name: req.device.name.clone(),
        submitter: me.name.clone(),
        files: req.device.files.len() as u32,
        records: req.records.len() as u32,
        size,
    };
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || st2.plugins.review(&s))
        .await
        .map_err(|_| AppError::internal())?
        .map_err(|why| AppError::new(ErrorCode::Forbidden, why))
}

/// `POST /submissions`.
pub async fn create(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<SubmitRequest>,
) -> AppResult<(StatusCode, Json<Submission>)> {
    let Checked { mut req, bodies } = precheck(&u, req)?;
    let me = who(&u);
    let trusted = u.row.trusted;
    let guest = u.row.role == freebv_api::perm::roles::GUEST;
    let sub_id = Id::new().to_string();
    let notes = plugin_review(&st, &me, &sub_id, &req).await?;
    let at_once = trusted && notes.is_empty();
    let quote = if at_once {
        plugin_reward(&st, &sub_id, &me.name, &req).await?
    } else {
        None
    };
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let settings = db::settings(&tx)?;
            let mut most = settings.open_submissions_per_user;
            if guest {
                most = most.min(crate::join::GUEST_OPEN_SUBMISSIONS);
            }
            if sdb::open_count(&tx, &me.id)? >= most {
                return Ok(Err(Refuse::TooMany));
            }
            let (name, size, hashes) = match resolve(&tx, &me, &mut req, None)? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            sdb::insert(
                &tx,
                &sub_id,
                &me.id,
                &Content {
                    req: &req,
                    name: &name,
                    size,
                    hashes: &hashes,
                },
            )?;
            db::queue_extracts(&tx, &req.device.files)?;
            db::audit(&tx, Some(&me.id), "submission.create", &sub_id, &name)?;
            for (plugin, note) in &notes {
                crate::plugins::store::add_note(&tx, &sub_id, plugin, note)?;
            }
            if at_once {
                let said = "published directly (trusted)";
                if let Err(e) = approve_in(&tx, &sub_id, &me, said, &bodies, quote.as_ref())? {
                    return Ok(Err(e));
                }
            }
            tx.commit()?;
            Ok(Ok(to_api(c, sdb::get(c, &sub_id)?.ok_or(DbError::Join)?)?))
        })
        .await??;
    st.index_wake.notify_one();
    Ok((StatusCode::CREATED, Json(saved)))
}

/// `PUT /submissions/{id}`: the sender changes an open submission.
pub async fn update(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(req): Json<SubmitRequest>,
) -> AppResult<Json<Submission>> {
    let Checked { mut req, .. } = precheck(&u, req)?;
    let old = load_sub(&st, &u, &id).await?;
    if old.submitter_id.as_deref() != Some(u.id()) {
        return Err(AppError::forbidden());
    }
    if !old.state.is_open() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "this submission was already decided",
        ));
    }
    let me = who(&u);
    let sub_id = old.id;
    let notes = plugin_review(&st, &me, &sub_id, &req).await?;
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            match sdb::get(&tx, &sub_id)? {
                Some(r) if r.state.is_open() => {}
                _ => {
                    return Ok(Err(Refuse::Bad(
                        "this submission was already decided".into(),
                    )))
                }
            }
            let (name, size, hashes) = match resolve(&tx, &me, &mut req, Some(&sub_id))? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let before = sdb::files_of(&tx, &sub_id)?;
            sdb::replace(
                &tx,
                &sub_id,
                &Content {
                    req: &req,
                    name: &name,
                    size,
                    hashes: &hashes,
                },
            )?;
            db::queue_extracts(&tx, &req.device.files)?;
            sdb::drop_unused_staged(&tx, &me.id, &before)?;
            crate::plugins::store::clear_notes(&tx, &sub_id)?;
            for (plugin, note) in &notes {
                crate::plugins::store::add_note(&tx, &sub_id, plugin, note)?;
            }
            db::audit(&tx, Some(&me.id), "submission.update", &sub_id, &name)?;
            tx.commit()?;
            Ok(Ok(to_api(c, sdb::get(c, &sub_id)?.ok_or(DbError::Join)?)?))
        })
        .await??;
    st.index_wake.notify_one();
    Ok(Json(saved))
}

/// `DELETE /submissions/{id}`: the sender withdraws an open submission.
pub async fn withdraw(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let old = load_sub(&st, &u, &id).await?;
    if old.submitter_id.as_deref() != Some(u.id()) {
        return Err(AppError::forbidden());
    }
    if !old.state.is_open() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "this submission was already decided",
        ));
    }
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            let files = sdb::files_of(&tx, &old.id)?;
            sdb::delete(&tx, &old.id)?;
            sdb::drop_unused_staged(&tx, &uid, &files)?;
            db::audit(&tx, Some(&uid), "submission.withdraw", &old.id, &old.name)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /submissions`.
pub async fn list(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<SubmissionQuery>,
) -> AppResult<Json<SubmissionList>> {
    u.require(builtin::SUBMIT)
        .or_else(|_| u.require(builtin::REVIEW))?;
    let reviewer = u.can(builtin::REVIEW);
    let only = (q.mine || !reviewer).then(|| u.id().to_owned());
    let after = match q.cursor.as_deref() {
        None => None,
        Some(c) => {
            let bad = || AppError::bad("bad cursor");
            let (t, id) = c.split_once(':').ok_or_else(bad)?;
            let t: i64 = t.parse().map_err(|_| bad())?;
            let id = id.parse::<Id>().map_err(|_| bad())?.to_string();
            Some((t, id))
        }
    };
    let limit = q.limit.unwrap_or(DEFAULT_LIST).clamp(1, MAX_LIST);
    let state = q.state;
    let (mut rows, pending) = st
        .db
        .run(move |c| {
            let rows = sdb::list(c, only.as_deref(), state, after, limit + 1)?;
            let pending = if reviewer {
                Some(sdb::pending_count(c)?)
            } else {
                None
            };
            Ok((rows, pending))
        })
        .await?;
    let next = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|r| format!("{}:{}", r.updated, r.id))
    } else {
        None
    };
    Ok(Json(SubmissionList {
        submissions: rows.iter().map(summary).collect::<AppResult<_>>()?,
        next,
        pending,
    }))
}

/// `GET /submissions/{id}`.
pub async fn get(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<Json<Submission>> {
    let row = load_sub(&st, &u, &id).await?;
    Ok(Json(st.db.run(move |c| to_api(c, row)).await?))
}

/// `POST /submissions/{id}/review`.
pub async fn review(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(r): Json<Review>,
) -> AppResult<Json<Submission>> {
    u.require(builtin::REVIEW)?;
    submission::message_ok(&r.message).map_err(AppError::bad)?;
    if r.action != ReviewAction::Approve && r.message.trim().is_empty() {
        return Err(AppError::bad("say what to change, or why it is rejected"));
    }
    let row = load_sub(&st, &u, &id).await?;
    let me = who(&u);
    let quote = if r.action == ReviewAction::Approve
        && row.state == SubmissionState::Pending
        && row.submitter_id.is_some()
    {
        plugin_reward(&st, &row.id, &row.submitter, &row.req).await?
    } else {
        None
    };
    let quoted = quote.is_some().then_some(row.updated);
    let sub_id = row.id;
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(cur) = sdb::get(&tx, &sub_id)? else {
                return Ok(Err(Refuse::NotFound));
            };
            // Also when it changed after plugins looked at it.
            if [r.updated, quoted]
                .iter()
                .flatten()
                .any(|seen| *seen != cur.updated)
            {
                return Ok(Err(Refuse::Changed));
            }
            let res = match (r.action, cur.state) {
                (ReviewAction::Approve, SubmissionState::Pending) => {
                    let bodies = cur
                        .req
                        .records
                        .iter()
                        .map(|i| crate::sync::check(i.clone()).map(|x| x.body))
                        .collect::<Result<Vec<_>, _>>();
                    match bodies {
                        Ok(b) => approve_in(&tx, &sub_id, &me, &r.message, &b, quote.as_ref())?,
                        Err(_) => Err(Refuse::Bad("a note or reading is no longer valid".into())),
                    }
                }
                (ReviewAction::RequestChanges, SubmissionState::Pending) => {
                    sdb::decide(
                        &tx,
                        &sub_id,
                        SubmissionState::ChangesRequested,
                        &me.id,
                        &r.message,
                        None,
                    )?;
                    db::audit(&tx, Some(&me.id), "submission.changes", &sub_id, &cur.name)?;
                    Ok(())
                }
                (ReviewAction::Reject, s) if s.is_open() => {
                    sdb::decide(
                        &tx,
                        &sub_id,
                        SubmissionState::Rejected,
                        &me.id,
                        &r.message,
                        None,
                    )?;
                    if let Some(s) = &cur.submitter_id {
                        sdb::drop_unused_staged(&tx, s, &sdb::files_of(&tx, &sub_id)?)?;
                    }
                    db::audit(&tx, Some(&me.id), "submission.reject", &sub_id, &cur.name)?;
                    Ok(())
                }
                _ => Err(Refuse::Bad(format!(
                    "a submission that is {} can't be {}",
                    cur.state.as_str().replace('_', " "),
                    match r.action {
                        ReviewAction::Approve => "approved",
                        ReviewAction::RequestChanges => "sent back",
                        ReviewAction::Reject => "rejected",
                    }
                ))),
            };
            if let Err(e) = res {
                return Ok(Err(e));
            }
            tx.commit()?;
            Ok(Ok(to_api(c, sdb::get(c, &sub_id)?.ok_or(DbError::Join)?)?))
        })
        .await??;
    st.index_wake.notify_one();
    Ok(Json(saved))
}

/// Adds what a submission brings to an existing device. Never removes.
pub fn merge_into(target: &mut Device, add: &Device) {
    for f in &add.files {
        if !target.files.iter().any(|t| t.blob == f.blob) {
            target.files.push(f.clone());
        }
    }
    for (have, new) in [
        (&mut target.brand, &add.brand),
        (&mut target.model, &add.model),
        (&mut target.board_number, &add.board_number),
    ] {
        if have.trim().is_empty() {
            have.clone_from(new);
        }
    }
    for t in &add.tags {
        if target.tags.len() >= MAX_TAGS {
            break;
        }
        if !target.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            target.tags.push(t.clone());
        }
    }
}

/// Publishes a pending submission inside the caller's transaction.
fn approve_in(
    c: &Connection,
    sub_id: &str,
    reviewer: &UserInfo,
    message: &str,
    bodies: &[String],
    quote: Option<&Quote>,
) -> Result<Result<(), Refuse>, DbError> {
    let Some(sub) = sdb::get(c, sub_id)? else {
        return Ok(Err(Refuse::NotFound));
    };
    let settings = db::settings(c)?;
    if let Err(m) = licence_ok(&settings, &sub.req.device.files) {
        return Ok(Err(Refuse::Forbidden(m)));
    }
    let named: Vec<BlobHash> = sub
        .req
        .device
        .files
        .iter()
        .map(|f| f.blob)
        .chain(sub.req.records.iter().flat_map(photos))
        .collect();
    if let Some(h) = db::first_blocked(c, &named)? {
        return Ok(Err(Refuse::Forbidden(format!(
            "file {h} was blocked after it was sent in; reject the submission"
        ))));
    }
    let now = freebv_api::freebv_proto::now_ms();
    let author = sub.submitter_id.as_deref();
    let (device, visibility, owner) = match &sub.target {
        Some(t) => {
            let Some(DeviceRow {
                device: mut d,
                visibility,
                owner_id,
                ..
            }) = db::device(c, t)?
            else {
                return Ok(Err(Refuse::Bad(
                    "the device it adds to was deleted; reject it or ask for changes".into(),
                )));
            };
            if visibility != Visibility::Public {
                return Ok(Err(Refuse::Bad(
                    "the device it adds to is no longer public; reject it or ask for changes"
                        .into(),
                )));
            }
            merge_into(&mut d, &sub.req.device);
            d.meta.updated_ms = now.max(d.meta.updated_ms + 1);
            (d, visibility, owner_id)
        }
        None => {
            let mut d = sub.req.device.clone();
            if db::device(c, &d.id.to_string())?.is_some() {
                d.id = Id::new();
            }
            d.meta.author = sub.submitter.clone();
            d.meta.created_ms = now;
            d.meta.updated_ms = now;
            (d, Visibility::Public, author.map(str::to_owned))
        }
    };
    if let Err(e) = device::validate(&device) {
        return Ok(Err(Refuse::Bad(e)));
    }
    let dev_id = device.id.to_string();
    db::put_device_in(c, &device, visibility, owner.as_deref())?;
    db::queue_device(c, &device)?;
    for (item, body) in sub.req.records.iter().zip(bodies) {
        let rid = item.record.id().to_string();
        if let Some((kind, old)) = sdb::record(c, &dev_id, &rid)? {
            let old = crate::sync::parse_row(&kind, &old)?;
            if item.record.newer(&old) != std::cmp::Ordering::Greater {
                continue;
            }
        }
        sdb::put_record(
            c,
            &dev_id,
            author,
            &PutRecord {
                id: &rid,
                board: &item.board,
                kind: item.record.kind(),
                body,
                updated_ms: item.record.meta().updated_ms,
                photos: &photos(item),
            },
        )?;
    }
    if let Some(a) = author {
        sdb::credit(c, &dev_id, a)?;
        sdb::add_bonus(c, a, settings.submission_bonus)?;
        crate::ai::store::reward(c, a, sub_id, &sub.req, &sub.name, &reviewer.id, quote)?;
    }
    sdb::decide(
        c,
        sub_id,
        SubmissionState::Approved,
        &reviewer.id,
        message,
        Some(&dev_id),
    )?;
    if let Some(a) = author {
        sdb::drop_unused_staged(c, a, &sdb::files_of(c, sub_id)?)?;
    }
    db::audit(
        c,
        Some(&reviewer.id),
        "submission.approve",
        sub_id,
        &format!("{} -> device {dev_id}", sub.name),
    )?;
    Ok(Ok(()))
}

// ---- public records of a device -------------------------------------------

/// `GET /devices/{id}/records`.
pub async fn device_records(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Path(id): Path<String>,
) -> AppResult<Json<DeviceRecords>> {
    let u = reader(&st, u).await?;
    let id = parse_id(&id)?;
    load(&st, id.clone(), u.as_ref())
        .await?
        .filter(|r| can_see(u.as_ref(), r))
        .ok_or_else(AppError::not_found)?;
    let rows = st.db.run(move |c| sdb::records(c, &id)).await?;
    let records = rows
        .into_iter()
        .map(|(board, kind, body, author)| {
            Ok(PublicRecord {
                item: SyncItem {
                    board,
                    record: crate::sync::parse_row(&kind, &body)?,
                },
                author,
            })
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    Ok(Json(DeviceRecords { records }))
}

/// `DELETE /devices/{id}/records/{record}`: moderators and the device's
/// owner remove a public note or reading.
pub async fn delete_device_record(
    State(st): State<AppState>,
    u: User,
    Path((id, rid)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    u.require(builtin::READ)?;
    let id = parse_id(&id)?;
    let rid = parse_id(&rid)?;
    let row = load(&st, id.clone(), Some(&u))
        .await?
        .filter(|r| can_see(Some(&u), r))
        .ok_or_else(AppError::not_found)?;
    if !can_delete(&u, &row) {
        return Err(AppError::forbidden());
    }
    let uid = u.id().to_owned();
    let gone = st
        .db
        .run(move |c| {
            let gone = sdb::delete_record(c, &id, &rid)?;
            if gone {
                db::queue_device_id(c, &id)?;
                db::audit(c, Some(&uid), "device.record_delete", &id, &rid)?;
            }
            Ok(gone)
        })
        .await?;
    if gone {
        st.index_wake.notify_one();
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::not_found())
    }
}

/// Removes rejected submissions older than the server keeps them and idle
/// guests, and forgets idle addresses and names in the rate limiters.
pub async fn housekeeping(st: &AppState) -> Result<usize, DbError> {
    st.login_by_ip.retain_recent();
    st.login_by_name.retain_recent();
    if let Some(l) = st.request_limiter() {
        l.retain_recent();
    }
    st.db
        .run(|c| {
            let days = i64::from(db::settings(c)?.rejected_keep_days);
            let now = db::now();
            Ok(sdb::purge_rejected(c, now - days * 86_400)? + crate::join::purge_guests(c, now)?)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use freebv_api::freebv_proto::{BlobId, Licence};

    fn file(n: &str) -> DeviceFile {
        DeviceFile {
            blob: BlobId::of(n.as_bytes()),
            name: n.into(),
            size: 1,
            kind: FileKind::Boardview,
            licence: Licence::Unknown,
            label: String::new(),
        }
    }

    #[test]
    fn merge_adds_and_never_removes() {
        let mut t = Device::new("Target");
        t.brand = "Apple".into();
        t.tags = vec!["m1".into()];
        t.files.push(file("a.brd"));
        let mut add = Device::new("Other name");
        add.brand = "Not Apple".into();
        add.model = "A2338".into();
        add.tags = vec!["M1".into(), "usb-c".into()];
        add.files.push(file("a.brd"));
        add.files.push(file("b.pdf"));
        merge_into(&mut t, &add);
        assert_eq!(t.name, "Target");
        assert_eq!(t.brand, "Apple", "filled fields stay");
        assert_eq!(t.model, "A2338", "empty fields are filled");
        assert_eq!(t.tags, vec!["m1".to_owned(), "usb-c".to_owned()]);
        assert_eq!(t.files.len(), 2);
    }
}
