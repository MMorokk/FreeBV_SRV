//! Invites, sign-up and join requests.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use freebv_api::auth::{valid_password, valid_username};
use freebv_api::join::{
    CreateInvite, Invite, InviteCreated, JoinRequest, JoinState, JoinStatus, JoinStatusRequest,
    ReviewJoin, SignupRequest, SignupResult,
};
use freebv_api::perm::builtin;
use freebv_api::settings::JoinMode;
use freebv_api::ErrorCode;
use serde::Deserialize;

use crate::app::{check_rate, client_key, is_admin_right, AppState, ClientIp, User};
use crate::auth::{new_id, new_token, token_hash};
use crate::db::{self, JoinRow, UserRow};
use crate::error::{AppError, AppResult};
use crate::routes::start_session;

const DAY: i64 = 24 * 3600;

pub async fn create_invite(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<CreateInvite>,
) -> AppResult<(StatusCode, Json<InviteCreated>)> {
    u.require(builtin::INVITE)?;
    let unlimited = u.can(builtin::INVITE_UNLIMITED);
    if req.role.is_some() && !unlimited {
        return Err(AppError::forbidden());
    }
    let uses = req.uses.unwrap_or(1);
    if !(1..=100).contains(&uses) {
        return Err(AppError::bad("an invite can be used 1 to 100 times"));
    }
    let life = req.expires_in.unwrap_or(7 * DAY as u64);
    if !(3600..=90 * DAY as u64).contains(&life) {
        return Err(AppError::bad("an invite lasts between 1 hour and 90 days"));
    }
    if req.note.chars().count() > 200 {
        return Err(AppError::bad("the note is at most 200 characters"));
    }
    // An invite with admin rights is as good as an admin account, so making
    // one is admin work.
    let wanted = req.role.clone();
    let grants_admin = st
        .db
        .run(move |c| {
            let name = match wanted {
                Some(r) => r,
                None => db::settings(c)?.default_role,
            };
            Ok(db::role(c, &name)?
                .is_some_and(|r| r.permissions.iter().any(|p| is_admin_right(p.as_str()))))
        })
        .await?;
    if grants_admin {
        u.require_admin(&st, builtin::INVITE).await?;
    }
    let token = new_token();
    let th = token_hash(&token);
    let reviewer = u.can(builtin::REVIEW);
    let me = u.clone();
    let res = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let s = db::settings(&tx)?;
            let now = db::now();
            if !unlimited
                && s.invites_per_month > 0
                && db::invites_created_since(&tx, me.id(), now - 30 * DAY)?
                    >= u64::from(s.invites_per_month)
            {
                return Ok(Err(AppError::new(
                    ErrorCode::RateLimited,
                    "you have used this month's invites",
                )));
            }
            let role_name = req.role.unwrap_or(s.default_role.clone());
            let Some(role) = db::role(&tx, &role_name)? else {
                return Ok(Err(AppError::bad("no such role")));
            };
            // No one can hand out more than they hold themselves.
            if !role.permissions.iter().all(|p| me.can(p.as_str())) {
                return Ok(Err(AppError::forbidden()));
            }
            let inv = Invite {
                id: new_id(),
                created_by: me.id().to_owned(),
                role: role_name,
                uses_left: uses,
                expires: now + life as i64,
                created: now,
                needs_approval: s.user_invites_need_approval && !reviewer && !unlimited,
                note: req.note,
            };
            db::insert_invite(&tx, &inv, &th)?;
            db::audit(&tx, Some(me.id()), "invite.create", &inv.id, &inv.role)?;
            tx.commit()?;
            Ok(Ok(inv))
        })
        .await??;
    Ok((
        StatusCode::CREATED,
        Json(InviteCreated { invite: res, token }),
    ))
}

pub async fn list_invites(State(st): State<AppState>, u: User) -> AppResult<Json<Vec<Invite>>> {
    let all = u.can(builtin::MANAGE_USERS);
    if !all && !u.can(builtin::INVITE) {
        return Err(AppError::forbidden());
    }
    let me = u.id().to_owned();
    Ok(Json(
        st.db
            .run(move |c| db::invites(c, (!all).then_some(me.as_str())))
            .await?,
    ))
}

pub async fn delete_invite(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let all = u.can(builtin::MANAGE_USERS);
    let me = u.id().to_owned();
    st.db
        .run(move |c| {
            let Some(inv) = db::invite_by_id(c, &id)? else {
                return Ok(Err(AppError::not_found()));
            };
            if !all && inv.created_by != me {
                return Ok(Err(AppError::not_found()));
            }
            db::delete_invite(c, &id)?;
            db::audit(c, Some(&me), "invite.delete", &id, "")?;
            Ok(Ok(StatusCode::NO_CONTENT))
        })
        .await?
}

/// The invite's maker is still active, may still invite, and still holds
/// everything the invite gives.
fn inviter_still_may(c: &rusqlite::Connection, inv: &Invite) -> Result<bool, db::DbError> {
    let Some(maker) = db::user_by_id(c, &inv.created_by)?.filter(|u| !u.suspended) else {
        return Ok(false);
    };
    let (Some(theirs), Some(given)) = (db::role(c, &maker.role)?, db::role(c, &inv.role)?) else {
        return Ok(false);
    };
    Ok(theirs.allows(builtin::INVITE)
        && given.permissions.iter().all(|p| theirs.allows(p.as_str())))
}

enum Outcome {
    Account(UserRow),
    Pending(String),
}

pub async fn signup(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<SignupRequest>,
) -> AppResult<(StatusCode, Json<SignupResult>)> {
    check_rate(&st.login_by_ip, &client_key(ip))?;
    if !valid_username(&req.username) {
        return Err(AppError::bad("usernames are 3 to 32 of a-z, 0-9, _ - ."));
    }
    if !valid_password(&req.password) {
        return Err(AppError::bad("passwords are 10 to 256 characters"));
    }
    if req.note.chars().count() > 2000 || req.answers.len() > 20 {
        return Err(AppError::bad("the note or answers are too long"));
    }
    let hash = st
        .passwords
        .hash(req.password)
        .await
        .ok_or_else(AppError::internal)?;
    let check = new_token();
    let check_hash = token_hash(&check);
    let ip_s = ip.to_string();
    let out = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let s = db::settings(&tx)?;
            if db::user_by_name(&tx, &req.username)?.is_some()
                || db::username_pending(&tx, &req.username)?
            {
                return Ok(Err(AppError::new(
                    ErrorCode::Conflict,
                    "that username is taken",
                )));
            }
            let now = db::now();
            // (role, invited_by, needs review)
            let (role, invited_by, review) = match &req.invite {
                Some(tok) => {
                    let inv = db::invite_by_token(&tx, &token_hash(tok))?
                        .filter(|i| i.expires > now && i.uses_left > 0);
                    let inv = match inv {
                        Some(i) if inviter_still_may(&tx, &i)? => Some(i),
                        _ => None,
                    };
                    let Some(inv) = inv else {
                        return Ok(Err(AppError::new(
                            ErrorCode::Forbidden,
                            "the invite is invalid or used up",
                        )));
                    };
                    db::use_invite(&tx, &inv.id)?;
                    (inv.role, Some(inv.created_by), inv.needs_approval)
                }
                None => match s.join_mode {
                    JoinMode::PublicOpen => (s.default_role.clone(), None, false),
                    JoinMode::PublicWithApproval => {
                        for q in &s.join_questions {
                            if !q.accepts(req.answers.get(&q.id).map(String::as_str)) {
                                return Ok(Err(AppError::bad(format!(
                                    "please answer: {}",
                                    q.text
                                ))));
                            }
                        }
                        (s.default_role.clone(), None, true)
                    }
                    JoinMode::Private | JoinMode::PublicInviteOnly => {
                        return Ok(Err(AppError::new(
                            ErrorCode::Forbidden,
                            "this server joins by invite only",
                        )));
                    }
                },
            };
            let out = if review {
                // Keep only answers to questions that exist.
                let answers = req
                    .answers
                    .into_iter()
                    .filter(|(k, _)| s.join_questions.iter().any(|q| &q.id == k))
                    .collect();
                let j = JoinRow {
                    public: JoinRequest {
                        id: new_id(),
                        username: req.username,
                        answers,
                        note: req.note,
                        invited_by,
                        state: JoinState::Pending,
                        created: now,
                    },
                    password_hash: hash,
                    role,
                    message: String::new(),
                };
                db::insert_join(&tx, &j, &check_hash)?;
                db::audit(&tx, None, "join.request", &j.public.id, &ip_s)?;
                Outcome::Pending(check)
            } else {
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
                    created: now,
                    totp_enabled: false,
                };
                db::insert_user(&tx, &row)?;
                db::audit(&tx, Some(&row.id), "user.signup", &row.username, &ip_s)?;
                Outcome::Account(row)
            };
            tx.commit()?;
            Ok(Ok(out))
        })
        .await??;
    match out {
        Outcome::Account(row) => {
            let s = start_session(&st, row, String::new()).await?;
            Ok((StatusCode::CREATED, Json(SignupResult::Account(s))))
        }
        Outcome::Pending(check_token) => Ok((
            StatusCode::ACCEPTED,
            Json(SignupResult::Pending { check_token }),
        )),
    }
}

pub async fn join_status(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<JoinStatusRequest>,
) -> AppResult<Json<JoinStatus>> {
    check_rate(&st.login_by_ip, &client_key(ip))?;
    let h = token_hash(&req.check_token);
    let j = st
        .db
        .run(move |c| db::join_by_check(c, &h))
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(Json(JoinStatus {
        state: j.public.state,
        message: j.message,
    }))
}

#[derive(Deserialize)]
pub struct JoinQuery {
    state: Option<JoinState>,
}

pub async fn list_joins(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<JoinQuery>,
) -> AppResult<Json<Vec<JoinRequest>>> {
    u.require(builtin::REVIEW)?;
    let state = q.state.or(Some(JoinState::Pending));
    let v = st.db.run(move |c| db::joins(c, state)).await?;
    Ok(Json(v.into_iter().map(|j| j.public).collect()))
}

pub async fn review_join(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(req): Json<ReviewJoin>,
) -> AppResult<Json<JoinRequest>> {
    u.require(builtin::REVIEW)?;
    if req.message.chars().count() > 2000 {
        return Err(AppError::bad("the message is at most 2000 characters"));
    }
    let me = u.id().to_owned();
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(j) = db::join_by_id(&tx, &id)? else {
                return Ok(Err(AppError::not_found()));
            };
            if j.public.state != JoinState::Pending {
                return Ok(Err(AppError::new(ErrorCode::Conflict, "already decided")));
            }
            let state = if req.approve {
                if db::user_by_name(&tx, &j.public.username)?.is_some() {
                    return Ok(Err(AppError::new(
                        ErrorCode::Conflict,
                        "that username was taken meanwhile",
                    )));
                }
                // The role may have been deleted or renamed since.
                let role = if db::role(&tx, &j.role)?.is_some() {
                    j.role.clone()
                } else {
                    db::settings(&tx)?.default_role
                };
                db::insert_user(
                    &tx,
                    &UserRow {
                        id: new_id(),
                        username: j.public.username.clone(),
                        password_hash: j.password_hash.clone(),
                        role,
                        private_files_quota: None,
                        private_notes_quota: None,
                        bonus_bytes: 0,
                        suspended: false,
                        trusted: false,
                        created: db::now(),
                        totp_enabled: false,
                    },
                )?;
                JoinState::Approved
            } else {
                JoinState::Declined
            };
            db::decide_join(&tx, &id, state, &req.message, &me)?;
            db::audit(
                &tx,
                Some(&me),
                if req.approve {
                    "join.approve"
                } else {
                    "join.decline"
                },
                &id,
                &j.public.username,
            )?;
            tx.commit()?;
            let mut out = j.public;
            out.state = state;
            Ok(Ok(Json(out)))
        })
        .await?
}

/// Guests started from one address are limited like sign-ins; guests may
/// have at most this many submissions waiting at once.
pub const GUEST_OPEN_SUBMISSIONS: u32 = 3;

/// `POST /auth/guest`: a session for someone without an account who wants
/// to send something for review. Needs `guest_submissions` on a public
/// server. The guest account can only submit and can't sign in again; it
/// is removed once nothing of its own is waiting and it hasn't been used
/// for a week.
pub async fn guest(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
) -> AppResult<(StatusCode, Json<freebv_api::auth::Session>)> {
    check_rate(&st.login_by_ip, &client_key(ip))?;
    let ip_s = ip.to_string();
    let row = st
        .db
        .run(move |c| {
            let s = db::settings(c)?;
            if !(s.guest_submissions && s.join_mode.is_public()) {
                return Ok(Err(AppError::new(
                    ErrorCode::Forbidden,
                    "this server takes submissions from members only",
                )));
            }
            let tx = c.transaction()?;
            let id = new_id();
            let row = UserRow {
                username: format!("guest-{}", id[..10].to_ascii_lowercase()),
                id,
                // Not a password hash: nobody can sign in as a guest.
                password_hash: "!guest".into(),
                role: freebv_api::perm::roles::GUEST.into(),
                private_files_quota: Some(0),
                private_notes_quota: Some(0),
                bonus_bytes: 0,
                suspended: false,
                trusted: false,
                created: db::now(),
                totp_enabled: false,
            };
            if !db::insert_user(&tx, &row)? {
                return Ok(Err(AppError::internal()));
            }
            db::audit(&tx, Some(&row.id), "user.guest", &row.username, &ip_s)?;
            tx.commit()?;
            Ok(Ok(row))
        })
        .await??;
    let s = start_session(&st, row, "guest".into()).await?;
    Ok((StatusCode::CREATED, Json(s)))
}

/// Removes guests with nothing waiting that haven't been used for a week.
pub fn purge_guests(c: &rusqlite::Connection, now: i64) -> Result<usize, db::DbError> {
    let week = now - 7 * 86_400;
    Ok(c.execute(
        "DELETE FROM users WHERE role = ?1 AND created < ?2
           AND NOT EXISTS (SELECT 1 FROM submissions s WHERE s.submitter = users.id
                           AND s.state IN ('pending', 'changes_requested'))
           AND NOT EXISTS (SELECT 1 FROM sessions x WHERE x.user_id = users.id
                           AND x.last_used >= ?2)",
        rusqlite::params![freebv_api::perm::roles::GUEST, week],
    )?)
}
