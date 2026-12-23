//! Server-shared AI help (see [`freebv_api::ai`]).
//!
//! The server is a feature endpoint, not a relay: every request to
//! Anthropic carries FreeBV's own system prompt and tool list
//! ([`freebv_ai::help`]), a model the admin allows, and a history checked
//! by [`check`]. Usage is logged per turn; the text is kept only when the
//! admin turns that on, and members are told.

pub mod anthropic;
pub mod check;
pub mod filter;
pub mod gate;
pub mod store;

use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use freebv_ai::{AiError, Model, Request, Usage, MODELS};
use freebv_api::ai::{
    self as api, AiAdmin, AiModel, AiSettings, AiStatus, AiUserAction, LedgerEntry, SetAiKey,
    TurnEvent, TurnReply, TurnRequest, TurnUsage,
};
use freebv_api::perm::builtin;
use freebv_api::ErrorCode;
use serde::Deserialize;

use crate::app::{AppState, User};
use crate::db::{self, now};
use crate::error::{AppError, AppResult};

/// Shared AI state.
pub struct AiState {
    pub gate: gate::Gate,
    url: RwLock<String>,
    http: OnceLock<Result<reqwest::Client, String>>,
}

impl Default for AiState {
    fn default() -> Self {
        Self {
            gate: gate::Gate::default(),
            url: RwLock::new(freebv_ai::anthropic::API_URL.to_owned()),
            http: OnceLock::new(),
        }
    }
}

impl AiState {
    /// Sends model calls somewhere else (tests).
    pub fn set_url(&self, url: &str) {
        *self.url.write().unwrap_or_else(|e| e.into_inner()) = url.to_owned();
    }

    fn url(&self) -> String {
        self.url.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn http(&self) -> AppResult<&reqwest::Client> {
        self.http
            .get_or_init(anthropic::http)
            .as_ref()
            .map_err(|e| {
                tracing::error!("AI HTTPS client: {e}");
                AppError::internal()
            })
    }
}

fn model(id: &str) -> Option<&'static Model> {
    MODELS.iter().find(|m| m.id == id)
}

fn model_info(m: &Model) -> AiModel {
    AiModel {
        id: m.id.to_owned(),
        label: m.label.to_owned(),
        purpose: m.purpose.to_owned(),
        input_usd_per_mtok: m.price[0],
        output_usd_per_mtok: m.price[1],
    }
}

/// Whether AI is switched on and has a key; used for `ServerInfo`.
pub fn is_on(c: &rusqlite::Connection) -> Result<bool, db::DbError> {
    Ok(store::settings(c)?.enabled && store::key(c)?.is_some())
}

/// Why `u` may not start a turn now, if they may not.
fn refusal(
    u: &User,
    s: &AiSettings,
    key: bool,
    m: &store::Member,
    b: &store::Balance,
    spent_micros: u64,
) -> Option<(ErrorCode, String)> {
    let no = |c, msg: &str| Some((c, msg.to_owned()));
    if !s.enabled || !key {
        return no(ErrorCode::Forbidden, "AI help is off on this server");
    }
    if !u.can(builtin::AI_USE) {
        return no(
            ErrorCode::Forbidden,
            "your role can't use AI on this server",
        );
    }
    if m.blocked {
        let why = if m.block_reason.is_empty() {
            String::new()
        } else {
            format!(": {}", m.block_reason)
        };
        return Some((
            ErrorCode::Forbidden,
            format!("a moderator turned off AI for your account{why}"),
        ));
    }
    let age_days = (now() - u.row.created) / 86_400;
    if age_days < i64::from(s.min_account_days) {
        return Some((
            ErrorCode::Forbidden,
            format!(
                "new accounts can use AI after {} days on this server",
                s.min_account_days
            ),
        ));
    }
    if s.adults_only && m.adult_at.is_none() {
        return no(
            ErrorCode::Forbidden,
            "AI help on this server is for people 18 or older; confirm your age first",
        );
    }
    if spent_micros >= u64::from(s.monthly_budget_usd) * 1_000_000 {
        return no(
            ErrorCode::QuotaExceeded,
            "this server's AI budget for the month is used up",
        );
    }
    if b.available() <= 0 {
        return no(
            ErrorCode::QuotaExceeded,
            "you have no AI credits left this month; approved submissions earn more",
        );
    }
    if s.daily_limit > 0 && b.last_day >= s.daily_limit {
        return no(
            ErrorCode::QuotaExceeded,
            "you reached today's AI limit; try again tomorrow",
        );
    }
    None
}

/// `GET /ai`.
pub async fn status(State(st): State<AppState>, u: User) -> AppResult<Json<AiStatus>> {
    let uid = u.id().to_owned();
    let (s, key, m, b, spent) = st
        .db
        .run(move |c| {
            let s = store::settings(c)?;
            let key = store::key(c)?.is_some();
            let t = now();
            Ok((
                s.clone(),
                key,
                store::member(c, &uid)?,
                store::balance(c, &uid, &s, t)?,
                store::spent_this_month(c, t)?,
            ))
        })
        .await?;
    let why = refusal(&u, &s, key, &m, &b, spent);
    Ok(Json(AiStatus {
        enabled: s.enabled && key,
        available: why.is_none(),
        reason: why.map(|w| w.1),
        models: s
            .models
            .iter()
            .filter_map(|id| model(id))
            .map(model_info)
            .collect(),
        allowance_left: b.allowance_left,
        monthly_allowance: s.monthly_allowance,
        bonus: b.bonus,
        needs_age_confirmation: s.adults_only && m.adult_at.is_none(),
        stores_conversations: s.store_conversations,
        reward_board: s.reward_board,
        reward_note: s.reward_note,
        reward_reading_set: s.reward_reading_set,
        streaming: true,
        max_photos: s.max_photos,
        read_by_plugins: st.plugins.ai_readers(),
    }))
}

/// `POST /ai/confirm-age`.
pub async fn confirm_age(State(st): State<AppState>, u: User) -> AppResult<StatusCode> {
    u.require(builtin::AI_USE)?;
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            store::confirm_adult(c, &uid)?;
            db::audit(c, Some(&uid), "ai.confirm_age", "", "")
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn ai_error(e: AiError) -> AppError {
    tracing::warn!("AI call failed: {e}");
    match e {
        AiError::NoKey | AiError::BadKey(_) | AiError::Forbidden(_) => AppError::new(
            ErrorCode::Other,
            "the server's AI key is not working; tell the server's admin",
        ),
        AiError::RateLimited(_) | AiError::Overloaded(_) => AppError::new(
            ErrorCode::RateLimited,
            "the AI service is busy; try again in a minute",
        ),
        AiError::BadRequest(m) => AppError::bad(format!("the AI service refused the request: {m}")),
        AiError::Server(_)
        | AiError::Network(_)
        | AiError::Parse(_)
        | AiError::Denied(_)
        | AiError::CutOff(_)
        | AiError::Stopped => {
            AppError::new(ErrorCode::Other, "the AI service had an error; try again")
        }
    }
}

/// Largest turn without photos: a long conversation with tool results.
const TEXT_LIMIT: usize = 8 << 20;
/// Largest turn with photos. Room for 20 of the size FreeBV sends.
const PHOTO_LIMIT: usize = 48 << 20;

/// `POST /ai/turn`.
pub async fn turn(
    State(st): State<AppState>,
    u: User,
    req: axum::extract::Request,
) -> AppResult<Json<TurnReply>> {
    let ready = prepare(&st, &u, req).await?;
    // On its own task: the call costs money from here on, so it is recorded
    // even when the app stops waiting for the answer.
    tokio::spawn(async move { finish_turn(&st, ready, |_| {}).await })
        .await
        .map_err(|_| AppError::internal())?
        .map(Json)
}

/// How often a quiet stream says it is still there.
const PING: Duration = Duration::from_secs(15);

/// `POST /ai/turn/stream`.
pub async fn turn_stream(
    State(st): State<AppState>,
    u: User,
    req: axum::extract::Request,
) -> AppResult<Response> {
    let ready = prepare(&st, &u, req).await?;
    // Unbounded, but an answer has a length limit; a slow reader must not
    // hold up the call.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    // On its own task, read to the end and charged in full even if the app
    // hangs up, as above.
    tokio::spawn(async move {
        let text = tx.clone();
        let end = match finish_turn(&st, ready, |t| {
            let _ = text.send(TurnEvent::Text { text: t });
        })
        .await
        {
            Ok(r) => TurnEvent::Done(Box::new(r)),
            Err(e) => TurnEvent::Error(e.0),
        };
        let _ = tx.send(end);
    });
    let lines = futures::stream::unfold(rx, |mut rx| async move {
        let ev = match tokio::time::timeout(PING, rx.recv()).await {
            Ok(None) => return None,
            Ok(Some(ev)) => ev,
            Err(_) => TurnEvent::Ping,
        };
        let line = serde_json::to_vec(&ev).map(|mut l| {
            l.push(b'\n');
            l
        });
        Some((line, rx))
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(lines),
    )
        .into_response())
}

/// A checked turn, ready to send.
struct Ready {
    settings: AiSettings,
    key: String,
    model: &'static Model,
    call: Request,
    user: String,
    _permit: gate::Permit,
}

/// Checks that `u` may start a turn now, then reads and checks the turn.
async fn prepare(st: &AppState, u: &User, req: axum::extract::Request) -> AppResult<Ready> {
    let uid = u.id().to_owned();
    let (s, key, m, b, spent) = st
        .db
        .run(move |c| {
            let s = store::settings(c)?;
            let key = store::key(c)?;
            let t = now();
            Ok((
                s.clone(),
                key,
                store::member(c, &uid)?,
                store::balance(c, &uid, &s, t)?,
                store::spent_this_month(c, t)?,
            ))
        })
        .await?;
    if let Some((code, msg)) = refusal(u, &s, key.is_some(), &m, &b, spent) {
        return Err(AppError::new(code, msg));
    }
    let Some(key) = key else {
        return Err(AppError::forbidden());
    };
    let permit = st
        .ai
        .gate
        .enter(u.id(), s.turns_per_minute, s.concurrent_turns)
        .map_err(|b| {
            AppError::new(
                ErrorCode::RateLimited,
                match b {
                    gate::Busy::Running => "wait for your last question to finish",
                    gate::Busy::TooMany => "too many AI questions in a minute; wait a little",
                },
            )
        })?;
    // Read only now, so nobody who may not ask can make the server hold a
    // large body, and nobody more of them than they may have turns.
    let limit = if s.max_photos > 0 {
        PHOTO_LIMIT
    } else {
        TEXT_LIMIT
    };
    let body = axum::body::to_bytes(req.into_body(), limit)
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::PayloadTooLarge,
                "the conversation is too large for this server; start a new one",
            )
        })?;
    let req: TurnRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad(format!("not a valid AI turn: {e}")))?;
    drop(body);
    let model_id = if req.model.is_empty() {
        s.models.first().cloned().unwrap_or_default()
    } else {
        req.model.clone()
    };
    let model = s
        .models
        .contains(&model_id)
        .then(|| model(&model_id))
        .flatten()
        .ok_or_else(|| AppError::bad("this server doesn't offer that model"))?;
    // FreeBV's tools, in FreeBV's order, limited to those the app can run.
    let tools: Vec<_> = freebv_ai::help::tools()
        .into_iter()
        .filter(|t| req.tools.contains(&t.name))
        .collect();
    let names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
    check::messages(&req.messages, &names, s.max_messages, s.max_photos).map_err(AppError::bad)?;
    let estimate = check::estimate_tokens(&req.messages);
    if estimate > u64::from(s.max_input_tokens) {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "the conversation is too long for this server (about {estimate} tokens, \
                 limit {}); start a new one",
                s.max_input_tokens
            ),
        ));
    }
    if st.plugins.handles("ai.request.filter") {
        let ask = freebv_plugin_host::server::ai::AiRequest {
            user: u.row.username.clone(),
            role: u.row.role.clone(),
            model: model.id.to_owned(),
            conversation: filter::conversation(&req.messages),
        };
        let st2 = st.clone();
        tokio::task::spawn_blocking(move || st2.plugins.filter_ai(&ask))
            .await
            .map_err(|_| AppError::internal())?
            .map_err(|why| AppError::new(ErrorCode::Forbidden, why))?;
    }
    let call = Request {
        model,
        system: freebv_ai::help::SYSTEM.to_owned(),
        tools,
        messages: req.messages,
    };
    Ok(Ready {
        settings: s,
        key,
        model,
        call,
        user: u.id().to_owned(),
        _permit: permit,
    })
}

/// Makes the call and charges for it.
async fn finish_turn(
    st: &AppState,
    turn: Ready,
    on_text: impl FnMut(String),
) -> AppResult<TurnReply> {
    let Ready {
        settings: s,
        key,
        model,
        call,
        user: uid,
        _permit,
    } = turn;
    let http = st.ai.http()?;
    let resp = match anthropic::stream(http, &st.ai.url(), &key, &call, on_text).await {
        Ok(r) => r,
        Err((e, used)) => {
            count_broken(st, uid, model, used, s).await;
            return Err(ai_error(e));
        }
    };
    let priced = MODELS.iter().find(|m| m.id == resp.model).unwrap_or(model);
    let cost = priced.cost(&resp.usage);
    let credits = api::credits_for(cost);
    let text = s.store_conversations.then(|| {
        let said = check::without_photos(&call.messages);
        serde_json::json!({"messages": said, "reply": resp.content}).to_string()
    });
    let answered = if resp.model.is_empty() {
        model.id.to_owned()
    } else {
        resp.model.clone()
    };
    let usage = resp.usage;
    let ans = answered.clone();
    let after = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let b = store::charge(
                &tx,
                &store::Turn {
                    user: &uid,
                    model: &ans,
                    input: usage.input,
                    output: usage.output,
                    cache_read: usage.cache_read,
                    cache_write: usage.cache_write,
                    cost_micros: (cost * 1e6).round().max(0.0) as u64,
                    credits,
                    text,
                },
                &s,
            )?;
            tx.commit()?;
            Ok(b)
        })
        .await?;
    Ok(TurnReply {
        content: resp.content,
        stop_reason: resp.stop_reason,
        refusal_category: resp.refusal_category,
        model: answered,
        usage: TurnUsage {
            input: usage.input,
            output: usage.output,
            cache_read: usage.cache_read,
            cache_write: usage.cache_write,
        },
        credits,
        allowance_left: after.allowance_left,
        bonus: after.bonus,
    })
}

/// An answer that broke off costs the member nothing, but the server still
/// pays for it, so its monthly budget must count it.
async fn count_broken(st: &AppState, user: String, model: &Model, used: Usage, s: AiSettings) {
    let cost = model.cost(&used);
    if cost <= 0.0 {
        return;
    }
    let id = model.id;
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            store::charge(
                &tx,
                &store::Turn {
                    user: &user,
                    model: id,
                    input: used.input,
                    output: used.output,
                    cache_read: used.cache_read,
                    cache_write: used.cache_write,
                    cost_micros: (cost * 1e6).round() as u64,
                    ..Default::default()
                },
                &s,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await;
    if let Err(e) = saved {
        tracing::error!("recording a broken AI answer: {e}");
    }
}

#[derive(Debug, Deserialize)]
pub struct LedgerQuery {
    #[serde(default)]
    pub user: Option<String>,
}

async fn user_id(st: &AppState, name: String) -> AppResult<String> {
    st.db
        .run(move |c| db::user_by_name(c, &name))
        .await?
        .map(|u| u.id)
        .ok_or_else(AppError::not_found)
}

/// `GET /ai/ledger`.
pub async fn ledger(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<LedgerQuery>,
) -> AppResult<Json<Vec<LedgerEntry>>> {
    let id = match q.user {
        Some(name) if name != u.row.username => {
            u.require(builtin::AI_MODERATE)?;
            user_id(&st, name).await?
        }
        _ => u.id().to_owned(),
    };
    Ok(Json(st.db.run(move |c| store::ledger(c, &id, 200)).await?))
}

/// `POST /ai/users/{username}`.
pub async fn user_action(
    State(st): State<AppState>,
    u: User,
    Path(name): Path<String>,
    Json(a): Json<AiUserAction>,
) -> AppResult<StatusCode> {
    u.require(builtin::AI_MODERATE)?;
    let target = user_id(&st, name.clone()).await?;
    let me = u.id().to_owned();
    match &a {
        AiUserAction::Block { reason } if !api::reason_ok(reason) => {
            return Err(AppError::bad("give a short reason"));
        }
        AiUserAction::Credits { amount, reason } => {
            if !api::reason_ok(reason) {
                return Err(AppError::bad("give a short reason"));
            }
            if *amount == 0 || amount.unsigned_abs() > 100_000_000 {
                return Err(AppError::bad("give or take 1 to 100000000 credits"));
            }
        }
        _ => {}
    }
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            match a {
                AiUserAction::Block { reason } => {
                    let r = reason.trim();
                    store::set_blocked(&tx, &target, true, r, &me)?;
                    db::audit(&tx, Some(&me), "ai.block", &name, r)?;
                }
                AiUserAction::Unblock => {
                    store::set_blocked(&tx, &target, false, "", &me)?;
                    db::audit(&tx, Some(&me), "ai.unblock", &name, "")?;
                }
                AiUserAction::Credits { amount, reason } => {
                    let r = reason.trim();
                    store::add(
                        &tx,
                        &target,
                        amount,
                        api::LedgerKind::Adjust,
                        "",
                        r,
                        Some(&me),
                    )?;
                    db::audit(
                        &tx,
                        Some(&me),
                        "ai.credits",
                        &name,
                        &format!("{amount}: {r}"),
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn masked(k: &str) -> String {
    freebv_ai::anthropic::ApiKey::new(k)
        .map(|k| k.masked())
        .unwrap_or_default()
}

async fn admin_view(st: &AppState) -> AppResult<AiAdmin> {
    let (settings, key, spent, usage) = st
        .db
        .run(|c| {
            let t = now();
            Ok((
                store::settings(c)?,
                store::key(c)?,
                store::spent_this_month(c, t)?,
                store::usage(c, t)?,
            ))
        })
        .await?;
    Ok(AiAdmin {
        settings,
        key: key.as_deref().map(masked),
        known_models: MODELS.iter().map(model_info).collect(),
        spent_this_month_usd: spent as f64 / 1e6,
        usage,
    })
}

/// `GET /admin/ai`.
pub async fn get_admin(State(st): State<AppState>, u: User) -> AppResult<Json<AiAdmin>> {
    u.require_admin(&st, builtin::AI_ADMIN).await?;
    Ok(Json(admin_view(&st).await?))
}

/// `PUT /admin/ai`.
pub async fn put_settings(
    State(st): State<AppState>,
    u: User,
    Json(s): Json<AiSettings>,
) -> AppResult<Json<AiAdmin>> {
    u.require_admin(&st, builtin::AI_ADMIN).await?;
    s.validate(|id| model(id).is_some())
        .map_err(|e| AppError::bad(e.to_string()))?;
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            let old = store::settings(&tx)?;
            store::set_settings(&tx, &s)?;
            let what = match (old.enabled, s.enabled) {
                (false, true) => "turned on",
                (true, false) => "turned off",
                _ => "",
            };
            db::audit(&tx, Some(&uid), "ai.settings", "", what)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(Json(admin_view(&st).await?))
}

/// `PUT /admin/ai/key`. Needs a code from the authenticator app right
/// now, not just the 12-hour admin check, when two-factor sign-in is on.
pub async fn put_key(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<SetAiKey>,
) -> AppResult<Json<AiAdmin>> {
    u.require_admin(&st, builtin::AI_ADMIN).await?;
    if u.row.totp_enabled {
        crate::routes::check_totp(&st, u.id(), &req.code).await?;
    }
    let key = match req.key.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(k) => {
            let ok = (20..=300).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic());
            if !ok {
                return Err(AppError::bad(
                    "that doesn't look like an API key from the Anthropic Console",
                ));
            }
            Some(k.to_owned())
        }
    };
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            store::set_key(&tx, key.as_deref())?;
            let (action, detail) = match &key {
                Some(k) => ("ai.key_set", masked(k)),
                None => ("ai.key_removed", String::new()),
            };
            db::audit(&tx, Some(&uid), action, "", &detail)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(Json(admin_view(&st).await?))
}
