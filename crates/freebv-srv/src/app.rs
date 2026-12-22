//! Shared state, request extractors and the router.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use freebv_api::perm::Role;
use freebv_api::ErrorCode;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use tower_http::timeout::TimeoutLayer;

use crate::auth::{token_hash, PasswordPool};
use crate::db::{self, Db, UserRow};
use crate::error::{AppError, AppResult};
use crate::storage::{Storage, StorageConfig};
use crate::{devices, join, routes, storage_move};

/// Largest JSON request body.
pub const JSON_LIMIT: usize = 1 << 20;

/// Everything a request handler can reach.
#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub db: Db,
    pub storage: Storage,
    pub passwords: PasswordPool,
    /// Login and setup attempts per client address.
    pub login_by_ip: DefaultKeyedRateLimiter<IpAddr>,
    /// Login attempts per username, wherever they come from.
    pub login_by_name: DefaultKeyedRateLimiter<String>,
    /// Wakes the background compressor after an upload.
    pub compress_wake: tokio::sync::Notify,
    /// The server's data folder; storage moved to a local folder goes here.
    pub data_dir: std::path::PathBuf,
    /// Where files are kept now, and whether that was chosen in the app.
    pub storage_cfg: std::sync::Mutex<(StorageConfig, bool)>,
    /// The latest storage move since start.
    pub storage_move: std::sync::Mutex<Option<freebv_api::storage::StorageMove>>,
    pub move_cancel: std::sync::atomic::AtomicBool,
    /// Device search.
    pub search: Arc<crate::search::Search>,
    /// Wakes the indexer after devices change.
    pub index_wake: tokio::sync::Notify,
    /// The program run as the sandboxed parser (`freebv-srv extract`);
    /// without one, files are not read and only device details are
    /// searchable.
    extractor: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// API requests per client address (`requests_per_minute`); `None`
    /// when off.
    request_limit: std::sync::RwLock<Option<Arc<DefaultKeyedRateLimiter<IpAddr>>>>,
    /// Server-shared AI: per-member limits and where model calls go.
    pub ai: crate::ai::AiState,
    /// Server plugins that are running. Loaded by [`AppState::load_plugins`].
    pub plugins: crate::plugins::Plugins,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    /// For tests: the data folder is the parent of the spool folder.
    pub fn new(db: Db, storage: Storage) -> Self {
        let tmp = storage.tmp_dir().to_path_buf();
        let data_dir = tmp.parent().map(|p| p.to_path_buf()).unwrap_or(tmp);
        let cfg = StorageConfig::Local {
            path: data_dir.join("blobs"),
        };
        Self::with_storage(db, storage, data_dir, cfg, false)
    }

    pub fn with_storage(
        db: Db,
        storage: Storage,
        data_dir: std::path::PathBuf,
        storage_cfg: StorageConfig,
        chosen_in_app: bool,
    ) -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get() / 2)
            .unwrap_or(1);
        let search = match crate::search::Search::open(&data_dir.join("index")) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("{e}; searching only works until the next start");
                #[allow(clippy::expect_used)]
                crate::search::Search::in_memory().expect("an index in memory")
            }
        };
        if search.fresh {
            if let Err(e) = db.conn().and_then(|c| crate::db::queue_all_devices(&c)) {
                tracing::error!("queueing devices for the search index: {e}");
            }
        }
        let per_min = |n: u32| Quota::per_minute(NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN));
        let rpm = db
            .conn()
            .and_then(|c| crate::db::settings(&c))
            .map(|s| s.requests_per_minute)
            .unwrap_or_else(|e| {
                tracing::error!("reading settings: {e}");
                0
            });
        let st = Self(Arc::new(Inner {
            db,
            storage,
            passwords: PasswordPool::new(threads.clamp(1, 4)),
            login_by_ip: RateLimiter::keyed(per_min(20)),
            login_by_name: RateLimiter::keyed(per_min(6)),
            compress_wake: tokio::sync::Notify::new(),
            data_dir,
            storage_cfg: std::sync::Mutex::new((storage_cfg, chosen_in_app)),
            storage_move: std::sync::Mutex::new(None),
            move_cancel: std::sync::atomic::AtomicBool::new(false),
            search: Arc::new(search),
            index_wake: tokio::sync::Notify::new(),
            extractor: std::sync::Mutex::new(None),
            request_limit: std::sync::RwLock::new(None),
            ai: crate::ai::AiState::default(),
            plugins: crate::plugins::Plugins::default(),
        }));
        st.set_request_limit(rpm);
        st
    }

    /// Sets how many API requests one address may make per minute; 0 turns
    /// the limit off. Changing it forgets earlier counts.
    pub fn set_request_limit(&self, per_minute: u32) {
        let l =
            NonZeroU32::new(per_minute).map(|n| Arc::new(RateLimiter::keyed(Quota::per_minute(n))));
        *self
            .request_limit
            .write()
            .unwrap_or_else(|e| e.into_inner()) = l;
    }

    pub fn request_limiter(&self) -> Option<Arc<DefaultKeyedRateLimiter<IpAddr>>> {
        self.request_limit
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Loads the enabled server plugins (compiles them: blocking).
    pub fn load_plugins(&self) {
        self.plugins.reload(&self.db);
    }

    /// Sets the program run as the sandboxed parser.
    pub fn set_extractor(&self, exe: Option<std::path::PathBuf>) {
        *self.extractor.lock().unwrap_or_else(|e| e.into_inner()) = exe;
    }

    pub fn extractor(&self) -> Option<std::path::PathBuf> {
        self.extractor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// What rate limits count by: an IPv4 address, or an IPv6 network (/64),
/// since one client can use any address in its network.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut s = v6.segments();
            s[4..].fill(0);
            IpAddr::V6(s.into())
        }
        v4 => v4,
    }
}

/// The client's address, or 0.0.0.0 when there is no socket (tests).
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(Self(ip))
    }
}

/// A signed-in, not suspended user and their role.
#[derive(Debug, Clone)]
pub struct User {
    pub row: UserRow,
    pub role: Role,
    pub token_hash: [u8; 32],
    /// When a two-factor code was last checked on this session.
    pub mfa_at: Option<i64>,
}

/// Rights to run the server itself, as opposed to using or moderating it.
pub fn is_admin_right(perm: &str) -> bool {
    perm.starts_with("admin.") || perm == freebv_api::perm::builtin::AI_ADMIN
}

/// How long a two-factor check covers admin work.
pub const ADMIN_MFA_SECS: i64 = 12 * 3600;

impl User {
    pub fn id(&self) -> &str {
        &self.row.id
    }

    pub fn can(&self, perm: &str) -> bool {
        self.role.allows(perm)
    }

    pub fn require(&self, perm: &str) -> AppResult<()> {
        if self.can(perm) {
            Ok(())
        } else {
            Err(AppError::forbidden())
        }
    }

    /// The caller holds every admin right `role` has. Someone with only
    /// part of the admin work must not hand themselves the rest, by giving
    /// out such a role or by taking over an account that has it.
    pub fn covers_admin_rights(&self, role: &Role) -> bool {
        role.permissions
            .iter()
            .map(|p| p.as_str())
            .filter(|p| is_admin_right(p))
            .all(|p| self.can(p))
    }

    /// For admin work: the permission, plus a two-factor check in the last
    /// 12 hours. Users with two-factor sign-in off are refused when the
    /// server requires it for admins.
    pub async fn require_admin(&self, st: &AppState, perm: &str) -> AppResult<()> {
        self.require(perm)?;
        if self.row.totp_enabled {
            let fresh = self.mfa_at.is_some_and(|t| db::now() - t <= ADMIN_MFA_SECS);
            return if fresh {
                Ok(())
            } else {
                Err(AppError::new(
                    ErrorCode::TwoFactorRequired,
                    "enter a code from your authenticator app to continue",
                ))
            };
        }
        if st.db.run(|c| db::settings(c)).await?.admin_two_factor {
            return Err(AppError::new(
                ErrorCode::TwoFactorRequired,
                "this server needs two-factor sign-in for admin work; turn it on first",
            ));
        }
        Ok(())
    }
}

/// Only refresh `last_used` this often, to keep reads cheap.
const TOUCH_EVERY: i64 = 60;

impl FromRequestParts<AppState> for User {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|t| !t.is_empty() && t.len() <= 128)
            .ok_or_else(AppError::unauthenticated)?;
        let th = token_hash(token);
        let found = st
            .db
            .run(move |c| {
                let Some((user, last_used, mfa_at)) = db::session(c, &th)? else {
                    return Ok(None);
                };
                let idle = db::settings(c)?.session_idle_secs as i64;
                let now = db::now();
                if now - last_used > idle {
                    db::delete_session(c, &th)?;
                    return Ok(None);
                }
                if user.suspended {
                    return Ok(None);
                }
                if now - last_used > TOUCH_EVERY {
                    db::touch_session(c, &th)?;
                }
                let role = db::role(c, &user.role)?;
                Ok(role.map(|role| User {
                    row: user,
                    role,
                    token_hash: th,
                    mfa_at,
                }))
            })
            .await?;
        found.ok_or_else(AppError::unauthenticated)
    }
}

/// A user if the request carries a valid session, otherwise nobody.
#[derive(Debug, Clone)]
pub struct MaybeUser(pub Option<User>);

impl FromRequestParts<AppState> for MaybeUser {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(Self(None));
        }
        User::from_request_parts(parts, st)
            .await
            .map(|u| Self(Some(u)))
    }
}

/// Refuses the request if `key` has used up its attempts.
pub fn check_rate<K: std::hash::Hash + Eq + Clone>(
    lim: &DefaultKeyedRateLimiter<K>,
    key: &K,
) -> AppResult<()> {
    lim.check_key(key)
        .map_err(|_| AppError::new(ErrorCode::RateLimited, "too many attempts; wait a minute"))
}

/// Refuses requests over `requests_per_minute` from one address. Requests
/// with no socket address (in-process tests) are not counted.
async fn limit_requests(
    axum::extract::State(st): axum::extract::State<AppState>,
    ClientIp(ip): ClientIp,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !ip.is_unspecified() {
        if let Some(l) = st.request_limiter() {
            if l.check_key(&client_key(ip)).is_err() {
                return AppError::new(ErrorCode::RateLimited, "too many requests; slow down")
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// Builds the API router.
pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/info", get(routes::info))
        .route("/setup", post(routes::setup))
        .route("/auth/login", post(routes::login))
        .route("/auth/logout", post(routes::logout))
        .route("/me", get(routes::me))
        .route("/me/two-factor/begin", post(routes::two_factor_begin))
        .route("/me/two-factor/enable", post(routes::two_factor_enable))
        .route("/me/two-factor/disable", post(routes::two_factor_disable))
        .route("/auth/two-factor", post(routes::two_factor_check))
        .route("/auth/signup", post(join::signup))
        .route("/auth/guest", post(join::guest))
        .route("/join-requests/status", post(join::join_status))
        .route(
            "/invites",
            get(join::list_invites).post(join::create_invite),
        )
        .route("/invites/{id}", delete(join::delete_invite))
        .route("/admin/join-requests", get(join::list_joins))
        .route("/admin/join-requests/{id}", post(join::review_join))
        .route("/blobs/missing", post(routes::blobs_missing))
        .route("/devices", get(devices::list).post(devices::create))
        .route("/search", get(devices::search))
        .route("/search/notes", get(devices::search_notes))
        .route("/sync", get(crate::sync::pull).post(crate::sync::push))
        .route(
            "/devices/{id}",
            get(devices::get)
                .put(devices::update)
                .delete(devices::delete),
        )
        .route(
            "/devices/{id}/records",
            get(crate::submissions::device_records),
        )
        .route(
            "/devices/{id}/records/{record}",
            delete(crate::submissions::delete_device_record),
        )
        .route(
            "/submissions",
            get(crate::submissions::list).post(crate::submissions::create),
        )
        .route(
            "/submissions/{id}",
            get(crate::submissions::get)
                .put(crate::submissions::update)
                .delete(crate::submissions::withdraw),
        )
        .route("/submissions/{id}/review", post(crate::submissions::review))
        .route(
            "/devices/{id}/shares/{group}",
            put(devices::share).delete(devices::unshare),
        )
        .route(
            "/groups",
            get(crate::groups::list).post(crate::groups::create),
        )
        .route(
            "/groups/{id}",
            patch(crate::groups::rename).delete(crate::groups::delete),
        )
        .route(
            "/groups/{id}/members/{username}",
            put(crate::groups::set_member).delete(crate::groups::remove_member),
        )
        .route(
            "/admin/settings",
            get(routes::get_settings).put(routes::put_settings),
        )
        .route("/admin/roles", get(routes::get_roles))
        .route(
            "/admin/roles/{name}",
            put(routes::put_role).delete(routes::delete_role),
        )
        .route(
            "/admin/users",
            get(routes::get_users).post(routes::create_user),
        )
        .route("/admin/users/{id}", patch(routes::update_user))
        .route("/admin/audit", get(routes::get_audit))
        .route(
            "/moderation/blocked",
            get(crate::moderation::list).post(crate::moderation::block),
        )
        .route(
            "/moderation/blocked/{hash}",
            delete(crate::moderation::unblock),
        )
        .route("/ai", get(crate::ai::status))
        .route("/ai/confirm-age", post(crate::ai::confirm_age))
        .route("/ai/ledger", get(crate::ai::ledger))
        .route("/ai/users/{username}", post(crate::ai::user_action))
        .route(
            "/admin/ai",
            get(crate::ai::get_admin).put(crate::ai::put_settings),
        )
        .route("/admin/ai/key", put(crate::ai::put_key))
        .route(
            "/admin/plugins/{id}",
            patch(crate::plugins::routes::update).delete(crate::plugins::routes::remove),
        )
        .route("/admin/plugins/{id}/log", get(crate::plugins::routes::log))
        .route(
            "/plugins/{id}/package",
            get(crate::plugins::routes::package),
        )
        .route("/admin/storage", get(storage_move::status))
        .route("/admin/storage/test", post(storage_move::test))
        .route("/admin/storage/move", post(storage_move::start))
        .route("/admin/storage/cancel", post(storage_move::cancel))
        .layer(DefaultBodyLimit::max(JSON_LIMIT))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));
    // An AI turn waits for the model, which can take minutes. It reads and
    // limits its own body, after checking who asks.
    let ai = Router::new()
        .route("/ai/turn", post(crate::ai::turn))
        .route("/ai/turn/stream", post(crate::ai::turn_stream))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            Duration::from_secs(300),
        ));
    // Plugin packages are uploaded whole.
    let plugins = Router::new()
        .route(
            "/admin/plugins",
            get(crate::plugins::routes::list).post(crate::plugins::routes::install),
        )
        .layer(DefaultBodyLimit::max(freebv_api::plugin::MAX_PACKAGE))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(120),
        ));
    // Blob transfers stream for as long as they need and enforce their own
    // size limit from the server settings.
    let blobs = Router::new()
        .route("/blobs/{hash}", put(routes::put_blob).get(routes::get_blob))
        .layer(DefaultBodyLimit::disable());
    Router::new()
        .nest(
            freebv_api::API_PREFIX,
            api.merge(ai).merge(plugins).merge(blobs),
        )
        .fallback(|| async { AppError::not_found() })
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            limit_requests,
        ))
        .with_state(state)
}
