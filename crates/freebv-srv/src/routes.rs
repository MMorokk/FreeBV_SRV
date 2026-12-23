//! Request handlers.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use freebv_api::admin::{AuditEntry, CreateUser, RoleUpdate, UpdateUser, UserSummary};
use freebv_api::auth::{
    valid_password, valid_username, DisableTwoFactor, LoginRequest, Me, PasswordCheck, Session,
    SetupRequest, TotpCode, TwoFactorSecret,
};
use freebv_api::blob::{self, BlobStored, Encoding, MissingRequest, MissingResponse};
use freebv_api::info::ServerInfo;
use freebv_api::perm::{builtin, roles, Permission, Role};
use freebv_api::settings::{JoinMode, Settings};
use freebv_api::{BlobHash, ErrorCode};
use futures::TryStreamExt;
use serde::Deserialize;

use crate::app::{check_rate, client_key, AppState, ClientIp, MaybeUser, User};
use crate::auth::{new_id, new_token, token_hash};
use crate::db::{self, UserRow};
use crate::error::{AppError, AppResult};
use crate::storage::StorageError;
use crate::{setup, totp};

// ---- public -------------------------------------------------------------

pub async fn info(State(st): State<AppState>) -> AppResult<Json<ServerInfo>> {
    let (s, needs_setup, stats, ai, plugins) = st
        .db
        .run(|c| {
            let s = db::settings(c)?;
            let stats = if s.join_mode.is_public() {
                let (public_devices, contributors) = db::public_stats(c)?;
                Some(freebv_api::info::ServerStats {
                    public_devices,
                    contributors,
                })
            } else {
                None
            };
            Ok((
                s,
                db::user_count(c)? == 0,
                stats,
                crate::ai::is_on(c)?,
                crate::plugins::routes::refs(c)?,
            ))
        })
        .await?;
    Ok(Json(ServerInfo {
        name: s.name,
        description: s.description,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        api_version: freebv_api::API_VERSION,
        join_mode: s.join_mode,
        anonymous_read: s.anonymous_read,
        guest_submissions: s.guest_submissions && s.join_mode.is_public(),
        allowed_content: s.allowed_content,
        rules: s.rules,
        community_links: s.community_links,
        needs_setup,
        join_questions: if s.join_mode == JoinMode::PublicWithApproval {
            s.join_questions
        } else {
            Vec::new()
        },
        features: [
            "s3",
            "zstd",
            "submissions",
            freebv_api::search::NOTES_FEATURE,
        ]
        .into_iter()
        .chain(ai.then_some("ai"))
        .map(str::to_owned)
        .collect(),
        plugins,
        stats,
    }))
}

// ---- accounts -----------------------------------------------------------

async fn me_for(st: &AppState, u: &User) -> AppResult<Me> {
    let id = u.row.id.clone();
    let quota_override = u.row.private_files_quota;
    let bonus = u.row.bonus_bytes;
    let (used, notes_used, settings) = st
        .db
        .run(move |c| {
            Ok((
                db::private_files_used(c, &id)?,
                db::records_used(c, &id)?,
                db::settings(c)?,
            ))
        })
        .await?;
    let default_quota = settings.private_files_quota;
    Ok(Me {
        id: u.row.id.clone(),
        username: u.row.username.clone(),
        role: u.role.name.clone(),
        permissions: u.role.permissions.iter().map(|p| p.to_string()).collect(),
        private_files_used: used,
        private_files_quota: quota_override
            .unwrap_or(default_quota)
            .saturating_add(bonus),
        private_notes_used: notes_used,
        private_notes_quota: u
            .row
            .private_notes_quota
            .unwrap_or(settings.private_notes_quota),
        two_factor: u.row.totp_enabled,
    })
}

pub(crate) async fn start_session(
    st: &AppState,
    user: UserRow,
    device: String,
) -> AppResult<Session> {
    let token = new_token();
    let th = token_hash(&token);
    let uid = user.id.clone();
    let device: String = device
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let role = st
        .db
        .run(move |c| {
            db::insert_session(c, &th, &uid, &device)?;
            db::role(c, &user.role).map(|r| (r, user))
        })
        .await?;
    let (Some(role), row) = role else {
        return Err(AppError::internal());
    };
    let u = User {
        row,
        role,
        token_hash: th,
        mfa_at: None,
    };
    Ok(Session {
        token,
        user: me_for(st, &u).await?,
    })
}

pub async fn setup(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<SetupRequest>,
) -> AppResult<Json<Session>> {
    check_rate(&st.login_by_ip, &client_key(ip))?;
    if !valid_username(&req.username) {
        return Err(AppError::bad("usernames are 3 to 32 of a-z, 0-9, _ - ."));
    }
    if !valid_password(&req.password) {
        return Err(AppError::bad("passwords are 10 to 256 characters"));
    }
    let hash = st
        .passwords
        .hash(req.password)
        .await
        .ok_or_else(AppError::internal)?;
    let user = UserRow {
        id: new_id(),
        username: req.username,
        password_hash: hash,
        role: roles::ADMIN.to_owned(),
        private_files_quota: None,
        private_notes_quota: None,
        bonus_bytes: 0,
        suspended: false,
        trusted: true,
        created: db::now(),
        totp_enabled: false,
    };
    let token = req.setup_token;
    let u = user.clone();
    let ok = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            if db::user_count(&tx)? != 0 || !setup::check_and_clear(&tx, &token)? {
                return Ok(false);
            }
            db::insert_user(&tx, &u)?;
            db::audit(&tx, Some(&u.id), "setup.first_admin", &u.username, "")?;
            tx.commit()?;
            Ok(true)
        })
        .await?;
    if !ok {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "setup is done or the token is wrong",
        ));
    }
    Ok(Json(start_session(&st, user, "setup".to_owned()).await?))
}

pub async fn login(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<Session>> {
    check_rate(&st.login_by_ip, &client_key(ip))?;
    if req.username.len() > 64 || req.password.len() > 1024 {
        return Err(AppError::bad("username or password too long"));
    }
    check_rate(&st.login_by_name, &req.username)?;
    let name = req.username.clone();
    let user = st.db.run(move |c| db::user_by_name(c, &name)).await?;
    let phc = user.as_ref().map(|u| u.password_hash.clone());
    let ok = st.passwords.verify(req.password, phc).await;
    let Some(user) = user.filter(|u| ok && !u.suspended) else {
        return Err(AppError::new(
            ErrorCode::Unauthenticated,
            "wrong username or password",
        ));
    };
    if user.totp_enabled {
        let Some(code) = req.totp else {
            return Err(AppError::new(
                ErrorCode::TwoFactorRequired,
                "enter the code from your authenticator app",
            ));
        };
        check_totp(&st, &user.id, &code).await?;
    }
    let uid = user.id.clone();
    let mfa = user.totp_enabled;
    st.db
        .run(move |c| db::audit(c, Some(&uid), "auth.login", "", &ip.to_string()))
        .await?;
    let session = start_session(&st, user, req.device_name).await?;
    if mfa {
        let th = token_hash(&session.token);
        st.db.run(move |c| db::set_session_mfa(c, &th)).await?;
    }
    Ok(Json(session))
}

/// Checks a code against the user's secret, with replay protection and a
/// per-user attempt limit.
pub(crate) async fn check_totp(st: &AppState, user: &str, code: &str) -> AppResult<()> {
    check_rate(&st.login_by_name, &format!("2fa:{user}"))?;
    let uid = user.to_owned();
    let code = code.to_owned();
    let ok = st
        .db
        .run(move |c| {
            let (secret, last) = db::totp(c, &uid)?;
            let Some(secret) = secret else {
                return Ok(false);
            };
            let now = db::now().max(0) as u64;
            match totp::verify(&secret, &code, now, last) {
                Some(step) => db::use_totp_step(c, &uid, step),
                None => Ok(false),
            }
        })
        .await?;
    if ok {
        Ok(())
    } else {
        Err(AppError::new(
            ErrorCode::TwoFactorRequired,
            "that code is not right; try the next one",
        ))
    }
}

async fn check_password(st: &AppState, u: &User, password: String) -> AppResult<()> {
    check_rate(&st.login_by_name, &u.row.username)?;
    if st
        .passwords
        .verify(password, Some(u.row.password_hash.clone()))
        .await
    {
        Ok(())
    } else {
        Err(AppError::new(ErrorCode::Unauthenticated, "wrong password"))
    }
}

pub async fn two_factor_begin(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<PasswordCheck>,
) -> AppResult<Json<TwoFactorSecret>> {
    if u.row.totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "two-factor sign-in is already on",
        ));
    }
    check_password(&st, &u, req.password).await?;
    let secret = crate::auth::random::<20>();
    let uid = u.row.id.clone();
    let name = st
        .db
        .run(move |c| {
            db::set_totp(c, &uid, Some(&secret), false)?;
            Ok(db::settings(c)?.name)
        })
        .await?;
    let b32 = totp::base32(&secret);
    Ok(Json(TwoFactorSecret {
        otpauth_url: totp::otpauth_url(&format!("FreeBV {name}"), &u.row.username, &b32),
        secret: b32,
    }))
}

pub async fn two_factor_enable(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<TotpCode>,
) -> AppResult<StatusCode> {
    if u.row.totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "two-factor sign-in is already on",
        ));
    }
    check_totp(&st, &u.row.id, &req.code).await?;
    let uid = u.row.id.clone();
    let th = u.token_hash;
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            tx.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?1", [&uid])?;
            // Other sessions were signed in without the second factor.
            tx.execute(
                "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
                rusqlite::params![uid, th.as_slice()],
            )?;
            db::set_session_mfa(&tx, &th)?;
            db::audit(&tx, Some(&uid), "auth.two_factor_on", "", "")?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn two_factor_disable(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<DisableTwoFactor>,
) -> AppResult<StatusCode> {
    if !u.row.totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "two-factor sign-in is off",
        ));
    }
    check_password(&st, &u, req.password).await?;
    check_totp(&st, &u.row.id, &req.code).await?;
    let uid = u.row.id.clone();
    st.db
        .run(move |c| {
            db::set_totp(c, &uid, None, false)?;
            db::audit(c, Some(&uid), "auth.two_factor_off", "", "")
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Re-checks the second factor on this session, for admin work.
pub async fn two_factor_check(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<TotpCode>,
) -> AppResult<StatusCode> {
    if !u.row.totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "two-factor sign-in is off",
        ));
    }
    check_totp(&st, &u.row.id, &req.code).await?;
    let th = u.token_hash;
    st.db.run(move |c| db::set_session_mfa(c, &th)).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn logout(State(st): State<AppState>, u: User) -> AppResult<StatusCode> {
    let th = u.token_hash;
    st.db.run(move |c| db::delete_session(c, &th)).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn me(State(st): State<AppState>, u: User) -> AppResult<Json<Me>> {
    Ok(Json(me_for(&st, &u).await?))
}

// ---- blobs --------------------------------------------------------------

fn can_send_files(u: &User) -> bool {
    u.can(builtin::UPLOAD) || u.can(builtin::PRIVATE_FILES) || u.can(builtin::SUBMIT)
}

pub async fn blobs_missing(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<MissingRequest>,
) -> AppResult<Json<MissingResponse>> {
    if !can_send_files(&u) {
        return Err(AppError::forbidden());
    }
    if req.hashes.len() > blob::MAX_MISSING_BATCH {
        return Err(AppError::bad("too many hashes in one request"));
    }
    let uid = u.row.id.clone();
    let missing = st
        .db
        .run(move |c| {
            let mut out = Vec::new();
            for h in req.hashes {
                if !db::can_read_blob(c, &h, &uid)? {
                    out.push(h);
                }
            }
            Ok(out)
        })
        .await?;
    Ok(Json(MissingResponse { missing }))
}

#[derive(Deserialize)]
pub struct PutBlobQuery {
    #[serde(default)]
    private: bool,
    /// For a submission: needs only `content.submit`, counts toward
    /// `submission_space`, readable by the sender and its reviewers.
    #[serde(default)]
    staged: bool,
}

fn parse_hash(s: &str) -> AppResult<BlobHash> {
    s.parse().map_err(|_| AppError::bad("not a blob hash"))
}

fn header_u64(h: &HeaderMap, name: &str) -> AppResult<Option<u64>> {
    h.get(name)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| AppError::bad(format!("bad {name} header")))
        })
        .transpose()
}

/// Bytes that count against the limit an upload falls under.
fn space_used(
    c: &rusqlite::Connection,
    user: &str,
    staged: bool,
    guest: bool,
) -> Result<u64, db::DbError> {
    if staged && guest {
        // All guests share one `submission_space`.
        crate::submissions_db::staged_used_by_guests(c)
    } else if staged {
        crate::submissions_db::staged_used(c, user)
    } else {
        db::private_files_used(c, user)
    }
}

pub async fn put_blob(
    State(st): State<AppState>,
    u: User,
    Path(hash): Path<String>,
    Query(q): Query<PutBlobQuery>,
    headers: HeaderMap,
    body: Body,
) -> AppResult<(StatusCode, Json<BlobStored>)> {
    let hash = parse_hash(&hash)?;
    if q.staged && q.private {
        return Err(AppError::bad("a file is either private or staged"));
    }
    if q.staged {
        u.require(builtin::SUBMIT)?;
    } else if q.private {
        u.require(builtin::PRIVATE_FILES)?;
    } else {
        u.require(builtin::UPLOAD)?;
    }
    let enc = match headers.get(blob::ENCODING_HEADER) {
        None => Encoding::Identity,
        Some(v) => v
            .to_str()
            .ok()
            .and_then(Encoding::parse)
            .ok_or_else(|| AppError::bad("unknown encoding"))?,
    };
    let declared = header_u64(&headers, blob::SIZE_HEADER)?;
    let uid = u.row.id.clone();
    let staged = q.staged;
    let guest = u.row.role == freebv_api::perm::roles::GUEST;
    let (settings, used, known, blocked) = st
        .db
        .run(move |c| {
            let used = space_used(c, &uid, staged, guest)?;
            Ok((
                db::settings(c)?,
                used,
                db::blob(c, &hash)?,
                db::is_blocked(c, &hash)?,
            ))
        })
        .await?;
    if blocked {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "this file is blocked on this server",
        ));
    }
    // Staged files share the quota checks below, with their own limit.
    let limited = q.private || staged;
    let quota = if staged {
        settings.submission_space
    } else {
        u.row
            .private_files_quota
            .unwrap_or(settings.private_files_quota)
            .saturating_add(u.row.bonus_bytes)
    };
    let full = if staged {
        "not enough space left for files waiting for review"
    } else {
        "not enough private space left"
    };
    if q.private && !settings.private_files_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "this server does not keep private files",
        ));
    }
    let max = settings.max_file_size;
    // Never take in more than could be kept.
    let room = if limited {
        quota.saturating_sub(used)
    } else {
        max
    };
    let size_hint = declared.or(known.as_ref().map(|b| b.size));
    if let Some(n) = size_hint {
        if n > max {
            return Err(AppError::new(
                ErrorCode::PayloadTooLarge,
                format!("the limit is {max} bytes"),
            ));
        }
        if limited && used.saturating_add(n) > quota {
            return Err(AppError::new(ErrorCode::QuotaExceeded, full));
        }
    }

    // The bytes are always received and checked, even for a blob the server
    // already has: holding the file is what grants access to it.
    let stream = body.into_data_stream().map_err(|e| e.to_string());
    let verified = match st.storage.receive(hash, enc, stream, max.min(room)).await {
        Err(StorageError::TooLarge { .. }) if room < max => {
            return Err(AppError::new(ErrorCode::QuotaExceeded, full));
        }
        r => r?,
    };
    let size = verified.size;
    if st.plugins.handles("upload.validate") {
        let visibility = if staged {
            "staged"
        } else if q.private {
            "private"
        } else {
            "public"
        };
        let upload = freebv_plugin_host::server::wit::Upload {
            hash: hash.to_string(),
            size,
            visibility: visibility.into(),
            role: u.row.role.clone(),
            head: verified
                .head(freebv_plugin_host::server::UPLOAD_HEAD)
                .map_err(|_| AppError::internal())?,
        };
        let st2 = st.clone();
        tokio::task::spawn_blocking(move || st2.plugins.validate_upload(&upload))
            .await
            .map_err(|_| AppError::internal())?
            .map_err(|why| AppError::new(ErrorCode::Forbidden, why))?;
    }
    // Checked again under the lock: the cleanup may have removed an unused
    // copy since the first look.
    let _keep = st.storage.keep().await;
    let stored_already = st.db.run(move |c| db::blob(c, &hash)).await?.is_some();
    if !stored_already {
        st.storage.put(verified).await?;
    }
    let uid = u.row.id.clone();
    let private = q.private;
    let created = st
        .db
        .run(move |c| {
            let mut tx = c.transaction()?;
            // Writing first takes the write lock: the space can't change
            // between the two looks at it below.
            let created = db::insert_blob(&tx, &hash, size)?;
            let sp = tx.savepoint()?;
            let used = |c: &rusqlite::Connection| space_used(c, &uid, staged, guest);
            let before = used(&sp)?;
            if staged {
                crate::submissions_db::add_staged_ref(&sp, &hash, &uid)?;
            } else {
                db::add_blob_ref(&sp, &hash, &uid, private)?;
            }
            let after = used(&sp)?;
            let fits = !limited || after <= before || after <= quota;
            if fits {
                sp.commit()?;
            } else {
                // Another upload took the space meanwhile. The file stays
                // listed with no user, so the cleanup removes it.
                drop(sp);
            }
            tx.commit()?;
            Ok(fits.then_some(created))
        })
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::QuotaExceeded, full))?;
    if created {
        st.compress_wake.notify_one();
    }
    let code = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((code, Json(BlobStored { hash, size })))
}

#[derive(Deserialize)]
pub struct GetBlobQuery {
    /// A device the file belongs to; grants access to files of unlisted
    /// devices.
    device: Option<String>,
    /// A submission naming the file; grants access to its sender and to
    /// reviewers.
    submission: Option<String>,
}

pub async fn get_blob(
    State(st): State<AppState>,
    MaybeUser(u): MaybeUser,
    Path(hash): Path<String>,
    Query(q): Query<GetBlobQuery>,
) -> AppResult<Response> {
    let hash = parse_hash(&hash)?;
    // Same answer for "missing" and "not yours", so ids can't be probed.
    let reviewer = u.as_ref().is_some_and(|u| u.can(builtin::REVIEW));
    let moderator = u.as_ref().is_some_and(|u| u.can(builtin::MODERATE));
    let submitter = u.as_ref().map(|u| u.row.id.clone());
    let submission = q
        .submission
        .map(|d| d.parse::<freebv_api::device::Id>().map(|i| i.to_string()))
        .transpose()
        .map_err(|_| AppError::not_found())?;
    let uid = match u {
        Some(u) if u.can(builtin::READ) => Some(u.row.id.clone()),
        Some(_) if submission.is_some() => None,
        Some(_) => return Err(AppError::not_found()),
        None => None,
    };
    let device = q
        .device
        .map(|d| d.parse::<freebv_api::device::Id>().map(|i| i.to_string()))
        .transpose()
        .map_err(|_| AppError::not_found())?;
    let row = st
        .db
        .run(move |c| {
            let anonymous = crate::devices::anonymous_ok(&db::settings(c)?);
            let ok = match &uid {
                Some(uid) => db::can_read_blob(c, &hash, uid)?,
                None => anonymous && db::is_public_blob(c, &hash)?,
            };
            let ok =
                ok || match &device {
                    Some(d) if uid.is_some() || anonymous => {
                        db::blob_in_device(c, &hash, d, uid.as_deref())?
                    }
                    _ => false,
                } || match (&submission, &submitter) {
                    (Some(s), Some(me)) => {
                        crate::submissions_db::get(c, s)?.is_some_and(|r| {
                            reviewer || r.submitter_id.as_deref() == Some(me.as_str())
                        }) && crate::submissions_db::names_blob(c, s, &hash)?
                    }
                    _ => false,
                };
            if ok && (moderator || !db::is_blocked(c, &hash)?) {
                db::blob(c, &hash)
            } else {
                Ok(None)
            }
        })
        .await?
        .ok_or_else(AppError::not_found)?;
    let (row, stream) = crate::jobs::open_blob(&st.db, &st.storage, row).await?;
    let mut res = Body::from_stream(stream).into_response();
    let h = res.headers_mut();
    let val = |s: String| HeaderValue::from_str(&s).map_err(|_| AppError::internal());
    h.insert(
        blob::ENCODING_HEADER,
        HeaderValue::from_static(row.encoding.as_str()),
    );
    h.insert(blob::SIZE_HEADER, val(row.size.to_string())?);
    h.insert(blob::HASH_HEADER, val(hash.to_string())?);
    h.insert(
        axum::http::header::CONTENT_LENGTH,
        val(row.stored_size.to_string())?,
    );
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    // Blobs never change, so a cache may keep them, but only for this user.
    h.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=31536000, immutable"),
    );
    Ok(res)
}

// ---- admin --------------------------------------------------------------

pub async fn get_settings(State(st): State<AppState>, u: User) -> AppResult<Json<Settings>> {
    u.require_admin(&st, builtin::MANAGE_SETTINGS).await?;
    Ok(Json(st.db.run(|c| db::settings(c)).await?))
}

pub async fn put_settings(
    State(st): State<AppState>,
    u: User,
    Json(s): Json<Settings>,
) -> AppResult<Json<Settings>> {
    u.require_admin(&st, builtin::MANAGE_SETTINGS).await?;
    s.validate().map_err(|e| AppError::bad(e.to_string()))?;
    let uid = u.row.id.clone();
    let saved = s.clone();
    let rpm = s.requests_per_minute;
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(role) = db::role(&tx, &s.default_role)? else {
                return Ok(Err(AppError::bad(
                    "default_role names a role that doesn't exist",
                )));
            };
            if s.default_role != db::settings(&tx)?.default_role && !u.covers_admin_rights(&role) {
                return Ok(Err(beyond_own_rights()));
            }
            db::set_settings(&tx, &s)?;
            db::audit(&tx, Some(&uid), "settings.update", "", "")?;
            tx.commit()?;
            Ok(Ok(()))
        })
        .await??;
    st.set_request_limit(rpm);
    Ok(Json(saved))
}

pub async fn get_roles(State(st): State<AppState>, u: User) -> AppResult<Json<Vec<Role>>> {
    let perm = if u.can(builtin::MANAGE_ROLES) {
        builtin::MANAGE_ROLES
    } else {
        builtin::MANAGE_USERS
    };
    u.require_admin(&st, perm).await?;
    Ok(Json(st.db.run(|c| db::roles(c)).await?))
}

fn beyond_own_rights() -> AppError {
    AppError::new(
        ErrorCode::Forbidden,
        "this needs admin rights that your own role doesn't have",
    )
}

/// Someone active can manage users and roles. No change may end that.
fn has_admin(c: &rusqlite::Connection) -> Result<bool, db::DbError> {
    Ok(db::active_users_with(c, builtin::MANAGE_USERS)? > 0
        && db::active_users_with(c, builtin::MANAGE_ROLES)? > 0)
}

fn no_admin_left() -> AppError {
    AppError::new(
        ErrorCode::Conflict,
        "that would leave the server without an admin",
    )
}

fn valid_role_name(n: &str) -> bool {
    (2..=32).contains(&n.len())
        && n.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

pub async fn put_role(
    State(st): State<AppState>,
    u: User,
    Path(name): Path<String>,
    Json(req): Json<RoleUpdate>,
) -> AppResult<Json<Role>> {
    u.require_admin(&st, builtin::MANAGE_ROLES).await?;
    if !valid_role_name(&name) {
        return Err(AppError::bad("role names are 2 to 32 of a-z, 0-9, _"));
    }
    if name == roles::ADMIN {
        return Err(AppError::bad("the admin role always has every permission"));
    }
    if req.permissions.len() > 256 {
        return Err(AppError::bad("too many permissions"));
    }
    let permissions = req
        .permissions
        .into_iter()
        .map(Permission::new)
        .collect::<Result<_, _>>()
        .map_err(|e| AppError::bad(e.to_string()))?;
    let uid = u.row.id.clone();
    let role = Role {
        name: name.clone(),
        permissions,
        builtin: false,
    };
    let r = role.clone();
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let old = db::role(&tx, &r.name)?;
            let added = Role {
                permissions: r
                    .permissions
                    .iter()
                    .filter(|p| !old.as_ref().is_some_and(|o| o.allows(p.as_str())))
                    .cloned()
                    .collect(),
                ..r.clone()
            };
            if !u.covers_admin_rights(&added) {
                return Ok(Err(beyond_own_rights()));
            }
            db::put_role(&tx, &r)?;
            db::audit(&tx, Some(&uid), "role.update", &r.name, "")?;
            if !has_admin(&tx)? {
                return Ok(Err(no_admin_left()));
            }
            let saved = db::role(&tx, &r.name)?;
            tx.commit()?;
            Ok(Ok(saved))
        })
        .await??;
    saved.map(Json).ok_or_else(AppError::internal)
}

pub async fn delete_role(
    State(st): State<AppState>,
    u: User,
    Path(name): Path<String>,
) -> AppResult<StatusCode> {
    u.require_admin(&st, builtin::MANAGE_ROLES).await?;
    let uid = u.row.id.clone();
    let res = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(r) = db::role(&tx, &name)? else {
                return Ok(Err(AppError::not_found()));
            };
            if r.builtin {
                return Ok(Err(AppError::bad(
                    "built-in roles can be edited but not deleted",
                )));
            }
            if db::users_in_role(&tx, &name)? > 0 || db::settings(&tx)?.default_role == name {
                return Ok(Err(AppError::new(
                    ErrorCode::Conflict,
                    "the role is still in use",
                )));
            }
            db::delete_role(&tx, &name)?;
            db::audit(&tx, Some(&uid), "role.delete", &name, "")?;
            tx.commit()?;
            Ok(Ok(()))
        })
        .await?;
    res.map(|()| StatusCode::NO_CONTENT)
}

fn summary(c: &rusqlite::Connection, u: UserRow) -> Result<UserSummary, db::DbError> {
    Ok(UserSummary {
        private_files_used: db::private_files_used(c, &u.id)?,
        last_seen: db::last_seen(c, &u.id)?,
        id: u.id,
        username: u.username,
        role: u.role,
        suspended: u.suspended,
        trusted: u.trusted,
        private_files_quota: u.private_files_quota,
        private_notes_quota: u.private_notes_quota,
        bonus_bytes: u.bonus_bytes,
        two_factor: u.totp_enabled,
        created: u.created,
    })
}

pub async fn get_users(State(st): State<AppState>, u: User) -> AppResult<Json<Vec<UserSummary>>> {
    if u.can(builtin::MANAGE_USERS) {
        u.require_admin(&st, builtin::MANAGE_USERS).await?;
    } else {
        u.require(builtin::MODERATE_USERS)?;
    }
    let v = st
        .db
        .run(|c| {
            db::users(c)?
                .into_iter()
                // Guests come and go with their submissions.
                .filter(|u| u.role != freebv_api::perm::roles::GUEST)
                .map(|u| summary(c, u))
                .collect()
        })
        .await?;
    Ok(Json(v))
}

pub async fn create_user(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<CreateUser>,
) -> AppResult<(StatusCode, Json<UserSummary>)> {
    u.require_admin(&st, builtin::MANAGE_USERS).await?;
    if !valid_username(&req.username) {
        return Err(AppError::bad("usernames are 3 to 32 of a-z, 0-9, _ - ."));
    }
    if !valid_password(&req.password) {
        return Err(AppError::bad("passwords are 10 to 256 characters"));
    }
    let hash = st
        .passwords
        .hash(req.password)
        .await
        .ok_or_else(AppError::internal)?;
    let actor = u.row.id.clone();
    let res = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let role = match req.role {
                Some(r) => r,
                None => db::settings(&tx)?.default_role,
            };
            let Some(r) = db::role(&tx, &role)? else {
                return Ok(Err(AppError::bad("no such role")));
            };
            if !u.covers_admin_rights(&r) {
                return Ok(Err(beyond_own_rights()));
            }
            let row = UserRow {
                id: new_id(),
                username: req.username,
                password_hash: hash,
                role,
                private_files_quota: None,
                private_notes_quota: None,
                bonus_bytes: 0,
                suspended: false,
                trusted: false,
                created: db::now(),
                totp_enabled: false,
            };
            if !db::insert_user(&tx, &row)? {
                return Ok(Err(AppError::new(
                    ErrorCode::Conflict,
                    "that username is taken",
                )));
            }
            db::audit(&tx, Some(&actor), "user.create", &row.id, &row.username)?;
            let s = summary(&tx, row)?;
            tx.commit()?;
            Ok(Ok(s))
        })
        .await?;
    res.map(|s| (StatusCode::CREATED, Json(s)))
}

pub async fn update_user(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(req): Json<UpdateUser>,
) -> AppResult<Json<UserSummary>> {
    let admin = u.can(builtin::MANAGE_USERS);
    let touches_admin_fields = req.reset_two_factor
        || req.role.is_some()
        || req.password.is_some()
        || req.private_files_quota.is_some()
        || req.private_notes_quota.is_some()
        || req.bonus_bytes.is_some();
    if touches_admin_fields && !admin {
        return Err(AppError::forbidden());
    }
    if !admin && !u.can(builtin::MODERATE_USERS) {
        return Err(AppError::forbidden());
    }
    if admin {
        u.require_admin(&st, builtin::MANAGE_USERS).await?;
    }
    let new_hash = match &req.password {
        Some(p) if !valid_password(p) => {
            return Err(AppError::bad("passwords are 10 to 256 characters"))
        }
        Some(p) => Some(
            st.passwords
                .hash(p.clone())
                .await
                .ok_or_else(AppError::internal)?,
        ),
        None => None,
    };
    let actor = u.row.id.clone();
    let res = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(mut row) = db::user_by_id(&tx, &id)? else {
                return Ok(Err(AppError::not_found()));
            };
            let target_role = db::role(&tx, &row.role)?;
            // Moderators can't act on anyone who can manage users.
            if !admin
                && target_role
                    .as_ref()
                    .is_some_and(|r| r.allows(builtin::MANAGE_USERS))
            {
                return Ok(Err(AppError::forbidden()));
            }
            // Nor can anyone act on an account with admin rights they lack.
            if target_role
                .as_ref()
                .is_some_and(|r| !u.covers_admin_rights(r))
            {
                return Ok(Err(beyond_own_rights()));
            }
            let mut sign_out = false;
            if let Some(role) = req.role {
                let Some(r) = db::role(&tx, &role)? else {
                    return Ok(Err(AppError::bad("no such role")));
                };
                if !u.covers_admin_rights(&r) {
                    return Ok(Err(beyond_own_rights()));
                }
                row.role = role;
                sign_out = true;
            }
            if let Some(s) = req.suspended {
                row.suspended = s;
                sign_out |= s;
            }
            if let Some(t) = req.trusted {
                row.trusted = t;
            }
            if let Some(h) = new_hash {
                row.password_hash = h;
                sign_out = true;
            }
            if let Some(q) = req.private_files_quota {
                row.private_files_quota = q;
            }
            if let Some(q) = req.private_notes_quota {
                row.private_notes_quota = q;
            }
            if let Some(b) = req.bonus_bytes {
                row.bonus_bytes = b;
            }
            db::update_user(&tx, &row)?;
            if req.reset_two_factor {
                db::set_totp(&tx, &row.id, None, false)?;
                row.totp_enabled = false;
                sign_out = true;
            }
            if !has_admin(&tx)? {
                return Ok(Err(no_admin_left()));
            }
            if sign_out {
                db::delete_user_sessions(&tx, &row.id)?;
            }
            db::audit(&tx, Some(&actor), "user.update", &row.id, &row.username)?;
            let s = summary(&tx, row)?;
            tx.commit()?;
            Ok(Ok(s))
        })
        .await?;
    res.map(Json)
}

#[derive(Deserialize)]
pub struct AuditQuery {
    before: Option<i64>,
    limit: Option<u32>,
}

pub async fn get_audit(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<AuditQuery>,
) -> AppResult<Json<Vec<AuditEntry>>> {
    u.require_admin(&st, builtin::AUDIT).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    Ok(Json(
        st.db
            .run(move |c| db::audit_entries(c, q.before, limit))
            .await?,
    ))
}
