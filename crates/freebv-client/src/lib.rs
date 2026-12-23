//! Client side of the FreeBV server protocol.
//!
//! The FreeBV app uses this crate to talk to FreeBV_SRV over HTTPS. The API
//! is blocking, so the app calls it from a worker thread and its UI thread
//! never waits on the network.
//!
//! Trust works like SSH for self-signed servers: [`probe`] shows the
//! certificate fingerprint, the user confirms it once, and from then on the
//! app connects with [`Trust::Pinned`] and refuses any other certificate.
//! Servers with a certificate from a public CA (Let's Encrypt and so on)
//! use [`Trust::System`].
//!
//! Every downloaded file is unpacked with a hard size limit and checked
//! against its BLAKE3 hash before it is written where the caller asked.

#![forbid(unsafe_code)]

mod lan;
mod lists;
mod tls;

pub use lan::{find_lan_servers, LanServer};
pub use lists::{fetch_server_list, key_line, verify as verify_list, FetchedList};

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;
use std::time::Duration;

pub use freebv_api as api;
use freebv_api::admin::{AuditEntry, CreateUser, RoleUpdate, UpdateUser, UserSummary};
use freebv_api::ai::{
    AiAdmin, AiSettings, AiStatus, AiUserAction, LedgerEntry, SetAiKey, TurnEvent, TurnReply,
    TurnRequest,
};
use freebv_api::auth::{
    DisableTwoFactor, LoginRequest, Me, PasswordCheck, Session, SetupRequest, TotpCode,
    TwoFactorSecret,
};
use freebv_api::blob::{self, BlobStored, Encoding, MissingRequest, MissingResponse};
use freebv_api::device::{DeviceInfo, DeviceList, DeviceQuery, Id, SaveDevice};
use freebv_api::group::{Group, GroupList, MemberUpdate, SaveGroup, ShareUpdate};
use freebv_api::info::ServerInfo;
use freebv_api::join::{
    CreateInvite, Invite, InviteCreated, JoinRequest, JoinState, JoinStatus, JoinStatusRequest,
    ReviewJoin, SignupRequest, SignupResult,
};
use freebv_api::moderation::{BlockRequest, Blocked, BlockedFile};
use freebv_api::perm::Role;
use freebv_api::plugin::{PluginInfo, PluginLogLine, PluginUpdate, PluginUpload, MAX_PACKAGE};
use freebv_api::search::{NoteQuery, NoteResults, SearchQuery, SearchResults};
use freebv_api::settings::Settings;
use freebv_api::storage::{StorageMove, StorageStatus, StorageTarget};
use freebv_api::submission::{
    DeviceRecords, Review, Submission, SubmissionList, SubmissionQuery, SubmitRequest,
};
use freebv_api::sync::{SyncPage, SyncPush, SyncPushed, SyncQuery};
use freebv_api::{ApiError, BlobHash, ErrorCode};
use reqwest::blocking::{RequestBuilder, Response};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;

pub use tls::fingerprint;

/// How the server's certificate is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// A certificate from a CA the operating system trusts.
    System,
    /// Exactly this certificate, by SHA-256 fingerprint (`AB:CD:…`, case and
    /// separators ignored). For self-signed servers.
    Pinned(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0} is not a valid server address; use host:port or https://host:port")]
    Address(String),
    #[error("the server answered: {0}")]
    Api(ApiError),
    #[error("the server's certificate does not match the one you confirmed")]
    CertificateChanged,
    #[error("network: {0}")]
    Http(#[from] reqwest::Error),
    #[error("the server sent a file that does not match its hash")]
    HashMismatch,
    #[error("the file is larger than the limit of {0} bytes")]
    TooLarge(u64),
    #[error("the server sent something unexpected: {0}")]
    Protocol(String),
    #[error("TLS setup: {0}")]
    Tls(#[from] rustls::Error),
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("server list: {0}")]
    List(String),
}

impl ClientError {
    /// The server's error code, if it sent one.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Api(e) => Some(e.code),
            _ => None,
        }
    }
}

pub type Result<T, E = ClientError> = std::result::Result<T, E>;

/// Normalises `host:port` or `https://host:port[/]` to `https://host:port`.
/// Plain `http://` is refused: FreeBV servers only speak HTTPS.
pub fn normalise_address(addr: &str) -> Result<String> {
    let a = addr.trim();
    let a = a.strip_suffix('/').unwrap_or(a);
    let rest = if let Some(r) = a.strip_prefix("https://") {
        r
    } else if a.contains("://") {
        return Err(ClientError::Address(addr.to_owned()));
    } else {
        a
    };
    let ok = !rest.is_empty()
        && !rest.contains(['/', '?', '#', '@', ' '])
        && rest.chars().all(|c| c.is_ascii_graphic());
    if !ok {
        return Err(ClientError::Address(addr.to_owned()));
    }
    let has_port = rest.rsplit_once(':').is_some_and(|(h, p)| {
        !h.is_empty() && p.parse::<u16>().is_ok() && (!h.contains(':') || h.ends_with(']'))
    });
    // A colon outside a bracketed IPv6 address must start a valid port.
    let bare_host_ok = !rest.contains(':') || (rest.starts_with('[') && rest.ends_with(']'));
    if !has_port && !bare_host_ok {
        return Err(ClientError::Address(addr.to_owned()));
    }
    Ok(if has_port {
        format!("https://{rest}")
    } else {
        format!("https://{rest}:8443")
    })
}

/// What a first contact with a server shows the user before they trust it.
#[derive(Debug, Clone)]
pub struct Probe {
    pub address: String,
    /// SHA-256 of the server's certificate, `AB:CD:…`.
    pub fingerprint: String,
    /// The certificate is valid under the system's CAs; no pin is needed.
    pub publicly_trusted: bool,
    pub info: ServerInfo,
}

/// Connects without trusting the certificate, records it, and reads only the
/// public `/info`. Nothing secret is sent.
pub fn probe(addr: &str) -> Result<Probe> {
    let address = normalise_address(addr)?;
    let (cfg, seen) = tls::recording_config()?;
    let http = build_http(cfg)?;
    let info: ServerInfo = parse(http.get(format!("{address}/api/v1/info")).send()?)?;
    let (fingerprint, publicly_trusted) = seen
        .get()
        .ok_or_else(|| ClientError::Protocol("no certificate".into()))?;
    Ok(Probe {
        address,
        fingerprint,
        publicly_trusted,
        info,
    })
}

fn build_http(cfg: rustls::ClientConfig) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .tls_backend_preconfigured(cfg)
        .connect_timeout(Duration::from_secs(10))
        .timeout(None)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("FreeBV-client/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

fn parse<T: DeserializeOwned>(res: Response) -> Result<T> {
    let body = read_reply(check(res)?, MAX_REPLY)?;
    serde_json::from_slice(&body).map_err(|e| ClientError::Protocol(e.to_string()))
}

/// Largest JSON reply read from a server.
const MAX_REPLY: u64 = 64 << 20;
/// Largest error reply.
const MAX_ERROR: u64 = 64 << 10;

/// Reads a reply into memory, giving up past `max` bytes: servers are not
/// trusted to stop.
fn read_reply(res: Response, max: u64) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    res.take(max + 1)
        .read_to_end(&mut body)
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    if body.len() as u64 > max {
        return Err(ClientError::TooLarge(max));
    }
    Ok(body)
}

fn check(res: Response) -> Result<Response> {
    if res.status().is_success() {
        return Ok(res);
    }
    let status = res.status();
    let body = read_reply(res, MAX_ERROR).unwrap_or_default();
    Err(match serde_json::from_slice::<ApiError>(&body) {
        Ok(e) => ClientError::Api(e),
        Err(_) => ClientError::Protocol(format!("HTTP {status}")),
    })
}

/// Files smaller than this are sent as they are; compressing them gains
/// nothing.
const COMPRESS_FROM: u64 = 4096;

/// A connection to one server. Cheap to clone; clones share connections.
#[derive(Clone)]
pub struct Client {
    base: String,
    http: reqwest::blocking::Client,
    token: Option<String>,
}

impl Client {
    pub fn new(addr: &str, trust: Trust) -> Result<Self> {
        let base = normalise_address(addr)?;
        let cfg = match trust {
            Trust::System => tls::system_config()?,
            Trust::Pinned(fp) => tls::pinned_config(&fp)?,
        };
        Ok(Self {
            base,
            http: build_http(cfg)?,
            token: None,
        })
    }

    pub fn address(&self) -> &str {
        &self.base
    }

    /// Uses a saved session token.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn req(&self, m: Method, path: &str) -> RequestBuilder {
        let mut r = self
            .http
            .request(m, format!("{}{}{path}", self.base, freebv_api::API_PREFIX));
        if let Some(t) = &self.token {
            r = r.bearer_auth(t);
        }
        r
    }

    fn send(&self, r: RequestBuilder) -> Result<Response> {
        r.send().map_err(|e| {
            if is_cert_error(&e) {
                ClientError::CertificateChanged
            } else {
                ClientError::Http(e)
            }
        })
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        parse(self.send(self.req(Method::GET, path))?)
    }

    fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        m: Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        parse(self.send(self.req(m, path).json(body))?)
    }

    // ---- public and account ----

    pub fn info(&self) -> Result<ServerInfo> {
        self.get("/info")
    }

    /// Creates the first admin with the server's one-time setup token and
    /// signs in as them.
    pub fn setup(&mut self, setup_token: &str, username: &str, password: &str) -> Result<Me> {
        let s: Session = self.call(
            Method::POST,
            "/setup",
            &SetupRequest {
                setup_token: setup_token.to_owned(),
                username: username.to_owned(),
                password: password.to_owned(),
            },
        )?;
        self.token = Some(s.token);
        Ok(s.user)
    }

    /// Signs in. `totp` is the authenticator code for accounts with
    /// two-factor sign-in; without it they fail with
    /// [`ErrorCode::TwoFactorRequired`], so the app can ask and retry.
    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        totp: Option<&str>,
        device_name: &str,
    ) -> Result<Me> {
        let s: Session = self.call(
            Method::POST,
            "/auth/login",
            &LoginRequest {
                username: username.to_owned(),
                password: password.to_owned(),
                device_name: device_name.to_owned(),
                totp: totp.map(str::to_owned),
            },
        )?;
        self.token = Some(s.token);
        Ok(s.user)
    }

    /// Creates an account, with an invite or answers to the server's join
    /// questions. On [`SignupResult::Account`] this client is signed in; on
    /// [`SignupResult::Pending`] keep the check token for [`Self::join_status`].
    /// Continues as a guest on a server with `guest_submissions`: the
    /// session can only send things for review. Keep its token to check on
    /// them later; a guest can't sign in again.
    pub fn guest(&mut self) -> Result<Me> {
        let s: Session = self.call(Method::POST, "/auth/guest", &serde_json::json!({}))?;
        self.token = Some(s.token);
        Ok(s.user)
    }

    pub fn signup(&mut self, req: &SignupRequest) -> Result<SignupResult> {
        let r: SignupResult = self.call(Method::POST, "/auth/signup", req)?;
        if let SignupResult::Account(s) = &r {
            self.token = Some(s.token.clone());
        }
        Ok(r)
    }

    /// How a pending join request went.
    pub fn join_status(&self, check_token: &str) -> Result<JoinStatus> {
        self.call(
            Method::POST,
            "/join-requests/status",
            &JoinStatusRequest {
                check_token: check_token.to_owned(),
            },
        )
    }

    // ---- invites and join requests ----

    pub fn invites(&self) -> Result<Vec<Invite>> {
        self.get("/invites")
    }
    pub fn create_invite(&self, req: &CreateInvite) -> Result<InviteCreated> {
        self.call(Method::POST, "/invites", req)
    }
    pub fn delete_invite(&self, id: &str) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/invites/{id}")))?).map(drop)
    }
    /// Join requests in `state` (pending when `None`). Needs `moderation.review`.
    pub fn join_requests(&self, state: Option<JoinState>) -> Result<Vec<JoinRequest>> {
        match state {
            None | Some(JoinState::Pending) => self.get("/admin/join-requests"),
            Some(JoinState::Approved) => self.get("/admin/join-requests?state=approved"),
            Some(JoinState::Declined) => self.get("/admin/join-requests?state=declined"),
        }
    }
    pub fn review_join(&self, id: &str, approve: bool, message: &str) -> Result<JoinRequest> {
        self.call(
            Method::POST,
            &format!("/admin/join-requests/{id}"),
            &ReviewJoin {
                approve,
                message: message.to_owned(),
            },
        )
    }

    pub fn logout(&mut self) -> Result<()> {
        check(self.send(self.req(Method::POST, "/auth/logout"))?)?;
        self.token = None;
        Ok(())
    }

    pub fn me(&self) -> Result<Me> {
        self.get("/me")
    }

    /// Starts turning on two-factor sign-in; show the secret or its QR code.
    pub fn two_factor_begin(&self, password: &str) -> Result<TwoFactorSecret> {
        self.call(
            Method::POST,
            "/me/two-factor/begin",
            &PasswordCheck {
                password: password.to_owned(),
            },
        )
    }

    /// Finishes turning it on with a code from the authenticator app.
    pub fn two_factor_enable(&self, code: &str) -> Result<()> {
        let r = self
            .req(Method::POST, "/me/two-factor/enable")
            .json(&TotpCode {
                code: code.to_owned(),
            });
        check(self.send(r)?).map(drop)
    }

    pub fn two_factor_disable(&self, password: &str, code: &str) -> Result<()> {
        let body = DisableTwoFactor {
            password: password.to_owned(),
            code: code.to_owned(),
        };
        check(self.send(self.req(Method::POST, "/me/two-factor/disable").json(&body))?).map(drop)
    }

    /// Renews the two-factor check that admin work needs every 12 hours.
    pub fn two_factor_check(&self, code: &str) -> Result<()> {
        let r = self.req(Method::POST, "/auth/two-factor").json(&TotpCode {
            code: code.to_owned(),
        });
        check(self.send(r)?).map(drop)
    }

    // ---- blobs ----

    /// Which of these the server needs uploaded.
    pub fn missing(&self, hashes: &[BlobHash]) -> Result<Vec<BlobHash>> {
        let mut out = Vec::new();
        for chunk in hashes.chunks(blob::MAX_MISSING_BATCH) {
            let r: MissingResponse = self.call(
                Method::POST,
                "/blobs/missing",
                &MissingRequest {
                    hashes: chunk.to_vec(),
                },
            )?;
            out.extend(r.missing);
        }
        Ok(out)
    }

    /// Uploads a file, compressed with zstd on the way when it is large
    /// enough. Skips the transfer if the server says it doesn't need it.
    pub fn upload_file(&self, path: &Path, private: bool) -> Result<BlobStored> {
        self.upload_with(path, &format!("private={private}"))
    }

    /// Uploads a file for a submission: needs only the right to submit,
    /// counts toward the server's `submission_space`, and is seen only by
    /// you and the reviewers until it is published.
    pub fn upload_staged(&self, path: &Path) -> Result<BlobStored> {
        self.upload_with(path, "staged=true")
    }

    fn upload_with(&self, path: &Path, query: &str) -> Result<BlobStored> {
        let (hash, size) = hash_file(path)?;
        if self.missing(&[hash])?.is_empty() {
            return Ok(BlobStored { hash, size });
        }
        let put = || {
            self.req(Method::PUT, &format!("/blobs/{hash}?{query}"))
                .header(blob::SIZE_HEADER, size.to_string())
        };
        let mut req = put();
        // Kept alive until the request is sent.
        let mut _packed = None;
        if size >= COMPRESS_FROM {
            let mut tmp = tempfile::tempfile()?;
            {
                let mut enc = zstd::Encoder::new(BufWriter::new(&mut tmp), 3)?;
                enc.set_pledged_src_size(Some(size))?;
                io::copy(&mut BufReader::new(File::open(path)?), &mut enc)?;
                enc.finish()?.flush()?;
            }
            tmp.rewind()?;
            let len = tmp.metadata()?.len();
            req = req
                .header(blob::ENCODING_HEADER, Encoding::Zstd.as_str())
                .body(reqwest::blocking::Body::sized(tmp.try_clone()?, len));
            _packed = Some(tmp);
        } else {
            req = req.body(std::fs::read(path)?);
        }
        match self.send(req) {
            // The server may refuse a file before it has all of it, and
            // reqwest then drops the answer. The limits are checked before
            // the file is read, so asking without it tells why. The one
            // answer that means nothing is that the empty file is wrong.
            Err(ClientError::Http(e)) if e.is_body() => {
                match parse::<BlobStored>(self.send(put().body(""))?) {
                    Err(why) if why.code().is_some_and(|c| c != ErrorCode::HashMismatch) => {
                        Err(why)
                    }
                    _ => Err(ClientError::Http(e)),
                }
            }
            r => parse(r?),
        }
    }

    /// Downloads a blob into `dest`: unpacks it with a limit of `max_size`
    /// bytes, checks its hash, and only then moves it into place.
    pub fn download(&self, hash: &BlobHash, dest: &Path, max_size: u64) -> Result<u64> {
        self.download_from(hash, None, dest, max_size)
    }

    /// Like [`Client::download`], naming the device the file belongs to.
    /// Needed for files of unlisted devices.
    pub fn download_from(
        &self,
        hash: &BlobHash,
        device: Option<&Id>,
        dest: &Path,
        max_size: u64,
    ) -> Result<u64> {
        let path = match device {
            Some(d) => format!("/blobs/{hash}?device={d}"),
            None => format!("/blobs/{hash}"),
        };
        self.download_path(hash, &path, dest, max_size)
    }

    /// Like [`Client::download`], for a file of a submission (its sender
    /// and reviewers only).
    pub fn download_submitted(
        &self,
        hash: &BlobHash,
        submission: &Id,
        dest: &Path,
        max_size: u64,
    ) -> Result<u64> {
        let path = format!("/blobs/{hash}?submission={submission}");
        self.download_path(hash, &path, dest, max_size)
    }

    fn download_path(
        &self,
        hash: &BlobHash,
        path: &str,
        dest: &Path,
        max_size: u64,
    ) -> Result<u64> {
        let path = path.to_owned();
        let res = check(self.send(self.req(Method::GET, &path))?)?;
        let header = |n: &str| {
            res.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        if header(blob::HASH_HEADER).as_deref() != Some(hash.to_string().as_str()) {
            return Err(ClientError::Protocol("wrong or missing hash header".into()));
        }
        let enc = header(blob::ENCODING_HEADER)
            .as_deref()
            .and_then(Encoding::parse)
            .ok_or_else(|| ClientError::Protocol("unknown encoding".into()))?;
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        let mut w = Hashing {
            h: blake3::Hasher::new(),
            w: BufWriter::new(tmp.as_file_mut()),
        };
        let n = match enc {
            Encoding::Identity => copy_limited(res, &mut w, max_size)?,
            Encoding::Zstd => {
                let mut d = zstd::Decoder::new(res)?;
                d.window_log_max(27)?;
                copy_limited(d, &mut w, max_size)?
            }
        };
        w.w.flush()?;
        let got = BlobHash::from_bytes(*w.h.finalize().as_bytes());
        drop(w);
        if got != *hash {
            return Err(ClientError::HashMismatch);
        }
        tmp.persist(dest).map_err(|e| ClientError::Io(e.error))?;
        Ok(n)
    }

    // ---- admin ----

    pub fn settings(&self) -> Result<Settings> {
        self.get("/admin/settings")
    }
    pub fn set_settings(&self, s: &Settings) -> Result<Settings> {
        self.call(Method::PUT, "/admin/settings", s)
    }
    pub fn roles(&self) -> Result<Vec<Role>> {
        self.get("/admin/roles")
    }
    pub fn set_role(&self, name: &str, permissions: Vec<String>) -> Result<Role> {
        self.call(
            Method::PUT,
            &format!("/admin/roles/{name}"),
            &RoleUpdate { permissions },
        )
    }
    pub fn delete_role(&self, name: &str) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/admin/roles/{name}")))?).map(drop)
    }
    pub fn users(&self) -> Result<Vec<UserSummary>> {
        self.get("/admin/users")
    }
    pub fn create_user(&self, u: &CreateUser) -> Result<UserSummary> {
        self.call(Method::POST, "/admin/users", u)
    }
    pub fn update_user(&self, id: &str, u: &UpdateUser) -> Result<UserSummary> {
        self.call(Method::PATCH, &format!("/admin/users/{id}"), u)
    }
    /// Where files are kept, and the latest move. Needs `admin.storage`.
    pub fn storage(&self) -> Result<StorageStatus> {
        self.get("/admin/storage")
    }
    /// Writes, reads back and deletes a small test file at `target`.
    pub fn storage_test(&self, target: &StorageTarget) -> Result<()> {
        check(self.send(self.req(Method::POST, "/admin/storage/test").json(target))?).map(drop)
    }
    /// Starts moving every file to `target` in the background; follow it
    /// with [`Self::storage`].
    pub fn storage_move(&self, target: &StorageTarget) -> Result<StorageMove> {
        self.call(Method::POST, "/admin/storage/move", target)
    }
    // ---- devices ----

    /// Devices the caller may see, newest change first. Pass the reply's
    /// `next` as `cursor` for the next page.
    pub fn devices(&self, q: &DeviceQuery) -> Result<DeviceList> {
        parse(self.send(self.req(Method::GET, "/devices").query(q))?)
    }
    pub fn device(&self, id: &Id) -> Result<DeviceInfo> {
        self.get(&format!("/devices/{id}"))
    }
    /// Searches device names, parts, nets and schematic text, best match
    /// first. `pending` in the reply counts files still being read.
    pub fn search(&self, q: &SearchQuery) -> Result<SearchResults> {
        parse(self.send(self.req(Method::GET, "/search").query(q))?)
    }
    /// Community notes: those published with public devices. Only on
    /// servers with `search::NOTES_FEATURE`.
    pub fn search_notes(&self, q: &NoteQuery) -> Result<NoteResults> {
        parse(self.send(self.req(Method::GET, "/search/notes").query(q))?)
    }
    // ---- groups and sharing ----

    /// The groups the caller is in.
    pub fn groups(&self) -> Result<GroupList> {
        self.get("/groups")
    }
    pub fn create_group(&self, name: &str) -> Result<Group> {
        self.call(
            Method::POST,
            "/groups",
            &SaveGroup {
                name: name.to_owned(),
            },
        )
    }
    pub fn rename_group(&self, id: &str, name: &str) -> Result<Group> {
        self.call(
            Method::PATCH,
            &format!("/groups/{id}"),
            &SaveGroup {
                name: name.to_owned(),
            },
        )
    }
    pub fn delete_group(&self, id: &str) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/groups/{id}")))?).map(drop)
    }
    /// Adds `username` to a group, or changes whether they manage it.
    pub fn set_member(&self, group: &str, username: &str, manager: bool) -> Result<Group> {
        self.call(
            Method::PUT,
            &format!("/groups/{group}/members/{username}"),
            &MemberUpdate { manager },
        )
    }
    /// Removes someone from a group; your own name leaves it.
    pub fn remove_member(&self, group: &str, username: &str) -> Result<()> {
        check(self.send(self.req(
            Method::DELETE,
            &format!("/groups/{group}/members/{username}"),
        ))?)
        .map(drop)
    }
    /// Shares one of your devices with a group you are in.
    pub fn share_device(&self, device: &Id, group: &str, can_edit: bool) -> Result<()> {
        check(
            self.send(
                self.req(Method::PUT, &format!("/devices/{device}/shares/{group}"))
                    .json(&ShareUpdate { can_edit }),
            )?,
        )
        .map(drop)
    }
    pub fn unshare_device(&self, device: &Id, group: &str) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/devices/{device}/shares/{group}")))?)
            .map(drop)
    }

    // ---- submissions ----

    /// Sends a device, files, notes or readings for review. Upload the
    /// files first with [`Client::upload_staged`] (or any upload).
    pub fn submit(&self, req: &SubmitRequest) -> Result<Submission> {
        self.call(Method::POST, "/submissions", req)
    }
    /// Changes one of your submissions that is waiting or was sent back.
    pub fn update_submission(&self, id: &Id, req: &SubmitRequest) -> Result<Submission> {
        self.call(Method::PUT, &format!("/submissions/{id}"), req)
    }
    pub fn withdraw_submission(&self, id: &Id) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/submissions/{id}")))?).map(drop)
    }
    /// Your submissions, or everyone's for reviewers.
    pub fn submissions(&self, q: &SubmissionQuery) -> Result<SubmissionList> {
        parse(self.send(self.req(Method::GET, "/submissions").query(q))?)
    }
    pub fn submission(&self, id: &Id) -> Result<Submission> {
        self.get(&format!("/submissions/{id}"))
    }
    pub fn review_submission(&self, id: &Id, r: &Review) -> Result<Submission> {
        self.call(Method::POST, &format!("/submissions/{id}/review"), r)
    }
    /// A device's public notes, reading sets and readings.
    pub fn device_records(&self, id: &Id) -> Result<DeviceRecords> {
        self.get(&format!("/devices/{id}/records"))
    }
    pub fn delete_device_record(&self, device: &Id, record: &Id) -> Result<()> {
        check(self.send(self.req(
            Method::DELETE,
            &format!("/devices/{device}/records/{record}"),
        ))?)
        .map(drop)
    }

    // ---- moderation ----

    pub fn blocked_files(&self) -> Result<Vec<BlockedFile>> {
        self.get("/moderation/blocked")
    }
    /// Blocks a file by hash, optionally taking it out of every device.
    pub fn block_file(&self, req: &BlockRequest) -> Result<Blocked> {
        self.call(Method::POST, "/moderation/blocked", req)
    }
    pub fn unblock_file(&self, hash: &BlobHash) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/moderation/blocked/{hash}")))?)
            .map(drop)
    }

    // ---- notes and readings sync ----

    /// Sends records changed on this computer; the server keeps the newer
    /// copy of each. Upload a note's photos first.
    pub fn sync_push(&self, p: &SyncPush) -> Result<SyncPushed> {
        self.call(Method::POST, "/sync", p)
    }
    /// Records changed on the server after `q.since`; repeat with the
    /// reply's `cursor` while `more` is true.
    pub fn sync_pull(&self, q: &SyncQuery) -> Result<SyncPage> {
        parse(self.send(self.req(Method::GET, "/sync").query(q))?)
    }

    /// Adds a device. Every file must be on the server already (see
    /// [`Client::missing`] and [`Client::upload_file`]).
    pub fn create_device(&self, d: &SaveDevice) -> Result<DeviceInfo> {
        self.call(Method::POST, "/devices", d)
    }
    pub fn update_device(&self, d: &SaveDevice) -> Result<DeviceInfo> {
        self.call(Method::PUT, &format!("/devices/{}", d.device.id), d)
    }
    pub fn delete_device(&self, id: &Id) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/devices/{id}")))?).map(drop)
    }

    pub fn storage_cancel(&self) -> Result<()> {
        check(self.send(self.req(Method::POST, "/admin/storage/cancel"))?).map(drop)
    }
    pub fn audit(&self, before: Option<i64>, limit: u32) -> Result<Vec<AuditEntry>> {
        let mut q = format!("/admin/audit?limit={limit}");
        if let Some(b) = before {
            q.push_str(&format!("&before={b}"));
        }
        self.get(&q)
    }

    // ---- server-shared AI ----

    /// Whether the server offers AI help and what the caller has left.
    pub fn ai_status(&self) -> Result<AiStatus> {
        self.get("/ai")
    }
    /// One model call. Can take minutes; run it off the UI thread.
    pub fn ai_turn(&self, req: &TurnRequest) -> Result<TurnReply> {
        self.call(Method::POST, "/ai/turn", req)
    }
    /// The same call on servers with `AiStatus::streaming`: hands the
    /// answer's text to `on_text` as it is written. `on_text` returns false
    /// to hang up; the reply is then `None`.
    pub fn ai_turn_stream(
        &self,
        req: &TurnRequest,
        on_text: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Option<TurnReply>> {
        let res = check(self.send(self.req(Method::POST, "/ai/turn/stream").json(req))?)?;
        let mut r = BufReader::new(res.take(MAX_REPLY));
        let mut line = Vec::new();
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line)? == 0 {
                return Err(ClientError::Protocol("the answer was cut off".into()));
            }
            let ev = serde_json::from_slice(&line)
                .map_err(|_| ClientError::Protocol("the answer was cut off".into()))?;
            match ev {
                TurnEvent::Text { text } => {
                    if !on_text(&text) {
                        return Ok(None);
                    }
                }
                TurnEvent::Done(r) => return Ok(Some(*r)),
                TurnEvent::Error(e) => return Err(ClientError::Api(e)),
                TurnEvent::Ping | TurnEvent::Other => {}
            }
        }
    }
    /// Confirms the signed-in user is 18 or older.
    pub fn ai_confirm_age(&self) -> Result<()> {
        check(self.send(self.req(Method::POST, "/ai/confirm-age"))?).map(drop)
    }
    /// Credit changes: one's own (`None`), or anyone's with `ai.moderate`.
    pub fn ai_ledger(&self, username: Option<&str>) -> Result<Vec<LedgerEntry>> {
        let r = self.req(Method::GET, "/ai/ledger");
        let r = match username {
            Some(u) => r.query(&[("user", u)]),
            None => r,
        };
        parse(self.send(r)?)
    }
    /// Blocks or unblocks someone from AI, or gives or takes credits.
    pub fn ai_user(&self, username: &str, a: &AiUserAction) -> Result<()> {
        check(
            self.send(
                self.req(Method::POST, &format!("/ai/users/{username}"))
                    .json(a),
            )?,
        )
        .map(drop)
    }
    /// AI settings, the masked key and this month's use. Needs `ai.admin`.
    pub fn ai_admin(&self) -> Result<AiAdmin> {
        self.get("/admin/ai")
    }
    pub fn set_ai_settings(&self, s: &AiSettings) -> Result<AiAdmin> {
        self.call(Method::PUT, "/admin/ai", s)
    }
    // ---- plugins ----

    /// Installed plugins. Needs `admin.plugins`.
    pub fn plugins(&self) -> Result<Vec<PluginInfo>> {
        self.get("/admin/plugins")
    }
    /// Installs or updates a plugin from a signed `.fbvp` package.
    pub fn install_plugin(&self, package: Vec<u8>, opts: &PluginUpload) -> Result<PluginInfo> {
        if package.len() > MAX_PACKAGE {
            return Err(ClientError::TooLarge(MAX_PACKAGE as u64));
        }
        parse(
            self.send(
                self.req(Method::POST, "/admin/plugins")
                    .query(opts)
                    .header("content-type", "application/octet-stream")
                    .timeout(Duration::from_secs(120))
                    .body(package),
            )?,
        )
    }
    pub fn update_plugin(&self, id: &str, u: &PluginUpdate) -> Result<PluginInfo> {
        self.call(Method::PATCH, &format!("/admin/plugins/{id}"), u)
    }
    pub fn remove_plugin(&self, id: &str) -> Result<()> {
        check(self.send(self.req(Method::DELETE, &format!("/admin/plugins/{id}")))?).map(drop)
    }
    pub fn plugin_log(&self, id: &str) -> Result<Vec<PluginLogLine>> {
        self.get(&format!("/admin/plugins/{id}/log"))
    }
    /// Downloads an app plugin's package and checks it against `sha256`
    /// (hex, from the server info).
    pub fn plugin_package(&self, id: &str, sha256: &str) -> Result<Vec<u8>> {
        use sha2::Digest;
        let res = check(self.send(self.req(Method::GET, &format!("/plugins/{id}/package")))?)?;
        let mut body = Vec::new();
        res.take(MAX_PACKAGE as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        if body.len() > MAX_PACKAGE {
            return Err(ClientError::TooLarge(MAX_PACKAGE as u64));
        }
        let got: String = sha2::Sha256::digest(&body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !got.eq_ignore_ascii_case(sha256) {
            return Err(ClientError::Protocol(
                "the plugin package does not match the server's list".into(),
            ));
        }
        Ok(body)
    }

    /// Sets (or with `None` removes) the server's Anthropic API key. `code`
    /// is a fresh authenticator code when two-factor sign-in is on.
    pub fn set_ai_key(&self, key: Option<&str>, code: &str) -> Result<AiAdmin> {
        self.call(
            Method::PUT,
            "/admin/ai/key",
            &SetAiKey {
                key: key.map(str::to_owned),
                code: code.to_owned(),
            },
        )
    }
}

fn is_cert_error(e: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = cur {
        if let Some(r) = s.downcast_ref::<rustls::Error>() {
            return matches!(r, rustls::Error::InvalidCertificate(_));
        }
        // An io::Error wrapping another error hides it from `source()`.
        cur = match s.downcast_ref::<io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => s.source(),
        };
    }
    false
}

/// BLAKE3 hash and size of a file, read in a stream.
pub fn hash_file(path: &Path) -> Result<(BlobHash, u64)> {
    let mut h = blake3::Hasher::new();
    let n = io::copy(
        &mut BufReader::with_capacity(256 << 10, File::open(path)?),
        &mut h,
    )?;
    Ok((BlobHash::from_bytes(*h.finalize().as_bytes()), n))
}

fn copy_limited(mut r: impl Read, w: &mut impl Write, limit: u64) -> Result<u64> {
    let mut buf = vec![0u8; 256 << 10];
    let mut n = 0u64;
    loop {
        let k = match r.read(&mut buf) {
            Ok(0) => return Ok(n),
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        n += k as u64;
        if n > limit {
            return Err(ClientError::TooLarge(limit));
        }
        w.write_all(&buf[..k])?;
    }
}

struct Hashing<W> {
    h: blake3::Hasher,
    w: W,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let k = self.w.write(b)?;
        self.h.update(&b[..k]);
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            normalise_address("shop.lan").unwrap(),
            "https://shop.lan:8443"
        );
        assert_eq!(
            normalise_address("192.168.1.20:9000").unwrap(),
            "https://192.168.1.20:9000"
        );
        assert_eq!(
            normalise_address("https://srv.example/").unwrap(),
            "https://srv.example:8443"
        );
        assert_eq!(
            normalise_address("[::1]:8443").unwrap(),
            "https://[::1]:8443"
        );
        for bad in [
            "http://x",
            "ftp://x",
            "",
            "a b",
            "x/y",
            "user@host",
            "https://",
        ] {
            assert!(normalise_address(bad).is_err(), "{bad}");
        }
    }
}
