//! SQLite database: users, sessions, roles, settings, blobs, audit log.
//!
//! SQLite runs in WAL mode behind a small connection pool. Calls are
//! synchronous; async code runs them through [`Db::run`], which uses a
//! blocking thread so the runtime never stalls on disk.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use freebv_api::blob::Encoding;
use freebv_api::perm::{default_roles, Permission, Role};
use freebv_api::settings::Settings;
use freebv_api::BlobHash;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, OptionalExtension};

pub type Pool = r2d2::Pool<SqliteConnectionManager>;
pub type Conn = r2d2::PooledConnection<SqliteConnectionManager>;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database pool: {0}")]
    Pool(#[from] r2d2::Error),
    #[error("stored data is invalid: {0}")]
    Corrupt(String),
    #[error("database task failed")]
    Join,
}

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Schema migrations, applied in order. `PRAGMA user_version` records how
/// many have run. Never edit a released entry; add a new one.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE roles (
    name        TEXT PRIMARY KEY,
    permissions TEXT NOT NULL,          -- JSON array of permission names
    builtin     INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE users (
    id                   TEXT PRIMARY KEY,      -- random, never a counter
    username             TEXT NOT NULL UNIQUE,
    password_hash        TEXT NOT NULL,         -- Argon2id PHC string
    role                 TEXT NOT NULL REFERENCES roles(name) ON UPDATE CASCADE,
    private_files_quota  INTEGER,               -- NULL: server default
    private_notes_quota  INTEGER,
    bonus_bytes          INTEGER NOT NULL DEFAULT 0,
    suspended            INTEGER NOT NULL DEFAULT 0,
    trusted              INTEGER NOT NULL DEFAULT 0,
    created              INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (
    token_hash  BLOB PRIMARY KEY,               -- BLAKE3 of the bearer token
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name TEXT NOT NULL DEFAULT '',
    created     INTEGER NOT NULL,
    last_used   INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE settings (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    json  TEXT NOT NULL
) STRICT;

CREATE TABLE blobs (
    hash         BLOB PRIMARY KEY,              -- 32 bytes
    size         INTEGER NOT NULL,              -- original bytes
    stored_size  INTEGER NOT NULL,
    encoding     TEXT NOT NULL CHECK (encoding IN ('identity', 'zstd')),
    compress_tried INTEGER NOT NULL DEFAULT 0,
    created      INTEGER NOT NULL
) STRICT;
CREATE INDEX blobs_to_compress ON blobs(compress_tried) WHERE compress_tried = 0;

-- Who may read a blob without going through a device: its uploaders. A
-- private reference counts toward that user's private quota.
CREATE TABLE blob_refs (
    hash     BLOB NOT NULL REFERENCES blobs(hash) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    private  INTEGER NOT NULL,
    created  INTEGER NOT NULL,
    PRIMARY KEY (hash, user_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX blob_refs_user ON blob_refs(user_id);

CREATE TABLE audit (
    id      INTEGER PRIMARY KEY,
    at      INTEGER NOT NULL,
    actor   TEXT,                               -- user id, NULL for the system
    action  TEXT NOT NULL,
    target  TEXT NOT NULL DEFAULT '',
    detail  TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX audit_at ON audit(at);
"#,
    r#"
CREATE TABLE invites (
    id             TEXT PRIMARY KEY,
    token_hash     BLOB NOT NULL UNIQUE,
    created_by     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role           TEXT NOT NULL REFERENCES roles(name) ON UPDATE CASCADE,
    uses_left      INTEGER NOT NULL,
    expires        INTEGER NOT NULL,
    created        INTEGER NOT NULL,
    needs_approval INTEGER NOT NULL,
    note           TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX invites_by ON invites(created_by, created);

CREATE TABLE join_requests (
    id            TEXT PRIMARY KEY,
    check_hash    BLOB NOT NULL UNIQUE,
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,             -- cleared once decided
    answers       TEXT NOT NULL,             -- JSON object
    note          TEXT NOT NULL,
    invited_by    TEXT REFERENCES users(id) ON DELETE SET NULL,
    role          TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'declined')),
    message       TEXT NOT NULL DEFAULT '',
    created       INTEGER NOT NULL,
    decided       INTEGER,
    decided_by    TEXT
) STRICT;
CREATE INDEX join_requests_state ON join_requests(state, created);
CREATE INDEX join_requests_name ON join_requests(username) WHERE state = 'pending';
"#,
    r#"
ALTER TABLE users ADD COLUMN totp_secret BLOB;              -- pending or active
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN mfa_at INTEGER;             -- last code check
"#,
    r#"
CREATE TABLE devices (
    id          TEXT PRIMARY KEY,                -- ULID chosen by the app
    owner       TEXT REFERENCES users(id) ON DELETE SET NULL,
    visibility  TEXT NOT NULL CHECK (visibility IN ('private', 'unlisted', 'public')),
    search      TEXT NOT NULL,                   -- lowercase words it is found by
    json        TEXT NOT NULL,                   -- freebv_proto::Device
    updated_ms  INTEGER NOT NULL
) STRICT;
CREATE INDEX devices_listed ON devices(visibility, updated_ms, id);
CREATE INDEX devices_owner ON devices(owner, updated_ms, id);

-- Files of a device, for access checks and to keep blobs alive.
CREATE TABLE device_files (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    hash      BLOB NOT NULL REFERENCES blobs(hash) ON DELETE CASCADE,
    PRIMARY KEY (device_id, hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_files_hash ON device_files(hash);
"#,
    r#"
-- What the sandboxed parser found in a file (see extract.rs).
CREATE TABLE extracts (
    hash     BLOB PRIMARY KEY REFERENCES blobs(hash) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('boardview', 'pdf')),
    ext      TEXT NOT NULL DEFAULT '',
    state    TEXT NOT NULL CHECK (state IN ('pending', 'done', 'failed')),
    summary  TEXT,                              -- JSON extract::Summary
    error    TEXT,
    updated  INTEGER NOT NULL
) STRICT;
CREATE INDEX extracts_pending ON extracts(state) WHERE state = 'pending';

-- Devices whose search entry must be rewritten.
CREATE TABLE index_queue (
    device_id TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;
"#,
    r#"
-- Synced notes, reading sets and readings (see freebv_api::sync). Each is
-- kept per owner: a record id pushed by someone else is a different row.
CREATE TABLE records (
    owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    board      BLOB NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('note', 'set', 'reading')),
    body       TEXT NOT NULL,                   -- the record as JSON
    updated_ms INTEGER NOT NULL,
    seq        INTEGER NOT NULL,                -- order of change, for pulls
    PRIMARY KEY (owner_id, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX records_seq ON records(owner_id, seq);

-- One counter for every change to records.
CREATE TABLE sync_seq (n INTEGER NOT NULL) STRICT;
INSERT INTO sync_seq (n) VALUES (0);
"#,
    r#"
-- Groups of people who share devices (see freebv_api::group).
CREATE TABLE groups (
    id       TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created  INTEGER NOT NULL
) STRICT;
CREATE INDEX groups_owner ON groups(owner_id);
CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    manager  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, user_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX group_members_user ON group_members(user_id);
CREATE TABLE device_shares (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    group_id  TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    can_edit  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, group_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_shares_group ON device_shares(group_id);
"#,
    r#"
-- Submissions (see freebv_api::submission). Staged files are blob_refs
-- with staged = 1: readable by their sender, counted toward
-- submission_space, dropped once no open submission of theirs names them.
ALTER TABLE blob_refs ADD COLUMN staged INTEGER NOT NULL DEFAULT 0;
CREATE TABLE submissions (
    id             TEXT PRIMARY KEY,             -- ULID
    submitter      TEXT REFERENCES users(id) ON DELETE CASCADE,
    target         TEXT,                         -- device id, NULL: new device
    state          TEXT NOT NULL CHECK (state IN
                       ('pending', 'changes_requested', 'approved', 'rejected')),
    json           TEXT NOT NULL,                -- freebv_api SubmitRequest
    name           TEXT NOT NULL,
    files          INTEGER NOT NULL,
    records        INTEGER NOT NULL,
    size           INTEGER NOT NULL,
    review_message TEXT NOT NULL DEFAULT '',
    reviewer       TEXT REFERENCES users(id) ON DELETE SET NULL,
    published      TEXT,
    created        INTEGER NOT NULL,
    updated        INTEGER NOT NULL
) STRICT;
CREATE INDEX submissions_state ON submissions(state, updated, id);
CREATE INDEX submissions_by ON submissions(submitter, updated, id);
-- Every file and photo a submission names, for reviewers' downloads and
-- to keep staged files alive.
CREATE TABLE submission_files (
    submission_id TEXT NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
    hash          BLOB NOT NULL REFERENCES blobs(hash) ON DELETE CASCADE,
    PRIMARY KEY (submission_id, hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX submission_files_hash ON submission_files(hash);
-- Public notes, reading sets and readings of a device.
CREATE TABLE device_records (
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    board      BLOB NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('note', 'set', 'reading')),
    body       TEXT NOT NULL,
    author     TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (device_id, id)
) STRICT, WITHOUT ROWID;
-- Photos of public notes: readable by whoever can see the device.
CREATE TABLE device_record_photos (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    record_id TEXT NOT NULL,
    hash      BLOB NOT NULL REFERENCES blobs(hash) ON DELETE CASCADE,
    PRIMARY KEY (device_id, record_id, hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_record_photos_hash ON device_record_photos(hash);
-- Whose submissions went into a device.
CREATE TABLE device_credits (
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    submissions INTEGER NOT NULL,
    PRIMARY KEY (device_id, user_id)
) STRICT, WITHOUT ROWID;
"#,
    r#"
-- Files moderators blocked by hash (see freebv_api::moderation).
CREATE TABLE blocked_blobs (
    hash       BLOB PRIMARY KEY,                -- 32 bytes; the blob may be gone
    reason     TEXT NOT NULL,
    blocked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    at         INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
"#,
    r#"
-- Server-shared AI (see freebv_api::ai and crate::ai::store).
-- One row per model call. text is kept only when the admin turns on
-- store_conversations.
CREATE TABLE ai_turns (
    id             INTEGER PRIMARY KEY,
    user_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
    at             INTEGER NOT NULL,
    model          TEXT NOT NULL,
    input          INTEGER NOT NULL,
    output         INTEGER NOT NULL,
    cache_read     INTEGER NOT NULL,
    cache_write    INTEGER NOT NULL,
    cost_micros    INTEGER NOT NULL,             -- US dollars x 1e6
    credits        INTEGER NOT NULL,
    from_allowance INTEGER NOT NULL,             -- the rest came from bonus credits
    text           TEXT
) STRICT;
CREATE INDEX ai_turns_user ON ai_turns(user_id, at);
CREATE INDEX ai_turns_at ON ai_turns(at);
-- Append-only: every change to someone's bonus credits.
CREATE TABLE ai_ledger (
    id        INTEGER PRIMARY KEY,
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at        INTEGER NOT NULL,
    amount    INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    reference TEXT NOT NULL DEFAULT '',          -- submission id, or turn:<id>
    reason    TEXT NOT NULL DEFAULT '',
    actor     TEXT REFERENCES users(id) ON DELETE SET NULL
) STRICT;
CREATE INDEX ai_ledger_user ON ai_ledger(user_id, kind, at);
CREATE INDEX ai_ledger_reference ON ai_ledger(reference);
CREATE TRIGGER ai_ledger_no_update BEFORE UPDATE ON ai_ledger
BEGIN SELECT RAISE(ABORT, 'ai_ledger is append-only'); END;
CREATE TABLE ai_users (
    user_id      TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    blocked      INTEGER NOT NULL DEFAULT 0,
    block_reason TEXT NOT NULL DEFAULT '',
    blocked_by   TEXT REFERENCES users(id) ON DELETE SET NULL,
    adult_at     INTEGER
) STRICT;
-- Existing servers: give the built-in roles their new AI permissions,
-- as a new server's defaults have them (admin gets all at every start).
UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'ai.use')
 WHERE builtin = 1 AND name IN ('moderator', 'uploader', 'reader')
   AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'ai.use');
UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'ai.moderate')
 WHERE builtin = 1 AND name = 'moderator'
   AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'ai.moderate');
"#,
    r#"
-- Plugins: signed .fbvp packages. Server plugins run on hooks; app plugins
-- are offered to (or required of) members.
CREATE TABLE plugins (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    manifest     TEXT NOT NULL,             -- plugin.toml as signed
    package      BLOB NOT NULL,             -- the .fbvp
    sha256       TEXT NOT NULL,
    key          TEXT NOT NULL,             -- minisign public key, pinned
    granted      TEXT NOT NULL DEFAULT '[]',-- JSON array (server plugins)
    required     INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    installed_at INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
) STRICT;
CREATE TABLE plugin_kv (
    plugin TEXT NOT NULL REFERENCES plugins(id) ON DELETE CASCADE,
    key    TEXT NOT NULL,
    value  BLOB NOT NULL,
    PRIMARY KEY (plugin, key)
) STRICT;
-- What server plugins said about a submission when it was sent.
CREATE TABLE submission_plugin_notes (
    submission_id TEXT NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
    plugin        TEXT NOT NULL,
    note          TEXT NOT NULL,
    PRIMARY KEY (submission_id, plugin)
) STRICT;
"#,
];

/// SQL true when device `d` is shared with the user bound at `{u}`
/// through a group they are in.
fn shared_with(u: &str) -> String {
    format!(
        "d.id IN (SELECT s.device_id FROM device_shares s \
         JOIN group_members m ON m.group_id = s.group_id WHERE m.user_id = {u})"
    )
}

/// The database.
#[derive(Clone, Debug)]
pub struct Db {
    pool: Pool,
}

fn configure(c: &mut Connection) -> rusqlite::Result<()> {
    // Transactions take the write lock when they start and wait for it. One
    // that reads first and asks for it later fails at once with "database
    // is locked" if anyone wrote in between; busy_timeout doesn't help it.
    c.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
    c.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA trusted_schema = OFF;",
    )
}

impl Db {
    /// Opens (or creates) the database file and brings its schema up to date.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        // It holds password hashes and keys. SQLite gives its -wal and
        // -shm files the same mode.
        crate::config::keep_private(path)
            .map_err(|e| DbError::Corrupt(format!("{}: {e}", path.display())))?;
        Self::from_manager(SqliteConnectionManager::file(path), 8)
    }

    /// A private in-memory database, for tests.
    pub fn memory() -> Result<Self, DbError> {
        // One connection: each in-memory connection would be its own database.
        Self::from_manager(SqliteConnectionManager::memory(), 1)
    }

    fn from_manager(m: SqliteConnectionManager, size: u32) -> Result<Self, DbError> {
        let m = m.with_init(configure);
        let pool = r2d2::Pool::builder().max_size(size).build(m)?;
        let db = Self { pool };
        db.migrate()?;
        db.seed()?;
        Ok(db)
    }

    pub fn conn(&self) -> Result<Conn, DbError> {
        Ok(self.pool.get()?)
    }

    /// Runs `f` with a connection on a blocking thread.
    pub async fn run<T, F>(&self, f: F) -> Result<T, DbError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, DbError> + Send + 'static,
    {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = pool.get()?;
            f(&mut c)
        })
        .await
        .map_err(|_| DbError::Join)?
    }

    fn migrate(&self) -> Result<(), DbError> {
        let mut c = self.conn()?;
        let v: usize = c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
        if v > MIGRATIONS.len() {
            return Err(DbError::Corrupt(format!(
                "database schema {v} is newer than this server ({}); upgrade freebv-srv",
                MIGRATIONS.len()
            )));
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(v) {
            let tx = c.transaction()?;
            tx.execute_batch(m)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    fn seed(&self) -> Result<(), DbError> {
        let c = self.conn()?;
        for r in default_roles() {
            c.execute(
                "INSERT OR IGNORE INTO roles (name, permissions, builtin) VALUES (?1, ?2, 1)",
                params![r.name, perms_json(&r)],
            )?;
            // The admin role always holds every built-in permission, including
            // ones added by a newer server version.
            if r.name == freebv_api::perm::roles::ADMIN {
                c.execute(
                    "UPDATE roles SET permissions = ?2 WHERE name = ?1",
                    params![r.name, perms_json(&r)],
                )?;
            }
        }
        let s = serde_json::to_string(&Settings::default())
            .map_err(|e| DbError::Corrupt(e.to_string()))?;
        c.execute(
            "INSERT OR IGNORE INTO settings (id, json) VALUES (1, ?1)",
            [s],
        )?;
        Ok(())
    }
}

fn perms_json(r: &Role) -> String {
    let v: Vec<&str> = r.permissions.iter().map(Permission::as_str).collect();
    serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_owned())
}

// ---- settings and roles -------------------------------------------------

pub fn settings(c: &Connection) -> Result<Settings, DbError> {
    let s: String = c.query_row("SELECT json FROM settings WHERE id = 1", [], |r| r.get(0))?;
    serde_json::from_str(&s).map_err(|e| DbError::Corrupt(e.to_string()))
}

pub fn set_settings(c: &Connection, s: &Settings) -> Result<(), DbError> {
    let j = serde_json::to_string(s).map_err(|e| DbError::Corrupt(e.to_string()))?;
    c.execute("UPDATE settings SET json = ?1 WHERE id = 1", [j])?;
    Ok(())
}

pub fn role(c: &Connection, name: &str) -> Result<Option<Role>, DbError> {
    let row = c
        .query_row(
            "SELECT permissions, builtin FROM roles WHERE name = ?1",
            [name],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?;
    let Some((perms, builtin)) = row else {
        return Ok(None);
    };
    let permissions =
        serde_json::from_str(&perms).map_err(|e| DbError::Corrupt(format!("role {name}: {e}")))?;
    Ok(Some(Role {
        name: name.to_owned(),
        permissions,
        builtin: builtin != 0,
    }))
}

pub fn roles(c: &Connection) -> Result<Vec<Role>, DbError> {
    let mut st = c.prepare("SELECT name FROM roles ORDER BY builtin DESC, name")?;
    let names: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    names
        .iter()
        .filter_map(|n| role(c, n).transpose())
        .collect()
}

pub fn put_role(c: &Connection, r: &Role) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO roles (name, permissions, builtin) VALUES (?1, ?2, 0)
         ON CONFLICT(name) DO UPDATE SET permissions = excluded.permissions",
        params![r.name, perms_json(r)],
    )?;
    Ok(())
}

// ---- meta ---------------------------------------------------------------

pub fn meta(c: &Connection, key: &str) -> Result<Option<String>, DbError> {
    Ok(
        c.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?,
    )
}

pub fn set_meta(c: &Connection, key: &str, value: Option<&str>) -> Result<(), DbError> {
    match value {
        Some(v) => c.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, v],
        )?,
        None => c.execute("DELETE FROM meta WHERE key = ?1", [key])?,
    };
    Ok(())
}

// ---- blobs --------------------------------------------------------------

/// What the database knows about a stored blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRow {
    pub hash: BlobHash,
    pub size: u64,
    pub stored_size: u64,
    pub encoding: Encoding,
}

pub fn blob(c: &Connection, hash: &BlobHash) -> Result<Option<BlobRow>, DbError> {
    c.query_row(
        "SELECT size, stored_size, encoding FROM blobs WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    )
    .optional()?
    .map(|(size, stored, enc)| {
        Ok(BlobRow {
            hash: *hash,
            size: size as u64,
            stored_size: stored as u64,
            encoding: Encoding::parse(&enc).ok_or_else(|| DbError::Corrupt(enc.clone()))?,
        })
    })
    .transpose()
}

/// Records a newly stored, uncompressed blob. Returns false if it was
/// already known.
pub fn insert_blob(c: &Connection, hash: &BlobHash, size: u64) -> Result<bool, DbError> {
    let n = c.execute(
        "INSERT OR IGNORE INTO blobs (hash, size, stored_size, encoding, created)
         VALUES (?1, ?2, ?2, 'identity', ?3)",
        params![hash.as_bytes().as_slice(), size as i64, now()],
    )?;
    Ok(n == 1)
}

/// Blobs the compressor hasn't looked at yet, oldest first.
pub fn blobs_to_compress(c: &Connection, limit: usize) -> Result<Vec<BlobRow>, DbError> {
    let mut st =
        c.prepare("SELECT hash FROM blobs WHERE compress_tried = 0 ORDER BY created LIMIT ?1")?;
    let hashes: Vec<Vec<u8>> = st
        .query_map([limit as i64], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    hashes
        .into_iter()
        .filter_map(|h| {
            let h: [u8; 32] = h.try_into().ok()?;
            blob(c, &BlobHash::from_bytes(h)).transpose()
        })
        .collect()
}

/// Every stored blob, for moving storage.
pub fn all_blobs(c: &Connection) -> Result<Vec<BlobRow>, DbError> {
    let mut st = c.prepare("SELECT hash, size, stored_size, encoding FROM blobs")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut v = Vec::new();
    for row in rows {
        let (h, size, stored, enc) = row?;
        let h: [u8; 32] = h
            .try_into()
            .map_err(|_| DbError::Corrupt("blob hash length".into()))?;
        v.push(BlobRow {
            hash: BlobHash::from_bytes(h),
            size: size as u64,
            stored_size: stored as u64,
            encoding: Encoding::parse(&enc).ok_or_else(|| DbError::Corrupt(enc.clone()))?,
        });
    }
    Ok(v)
}

/// Number of blobs and the bytes they take in storage.
pub fn blob_totals(c: &Connection) -> Result<(u64, u64), DbError> {
    Ok(c.query_row(
        "SELECT COUNT(*), COALESCE(SUM(stored_size), 0) FROM blobs",
        [],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
    )?)
}

/// Records the compressor's result: `Some(stored_size)` means the zstd copy
/// is now the one to serve.
pub fn set_compressed(
    c: &Connection,
    hash: &BlobHash,
    zstd_size: Option<u64>,
) -> Result<(), DbError> {
    let h = hash.as_bytes().as_slice();
    match zstd_size {
        Some(n) => c.execute(
            "UPDATE blobs SET encoding = 'zstd', stored_size = ?2, compress_tried = 1 WHERE hash = ?1",
            params![h, n as i64],
        )?,
        None => c.execute("UPDATE blobs SET compress_tried = 1 WHERE hash = ?1", [h])?,
    };
    Ok(())
}

/// Adds (or updates) a user's reference to a blob.
pub fn add_blob_ref(
    c: &Connection,
    hash: &BlobHash,
    user: &str,
    private: bool,
) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO blob_refs (hash, user_id, private, created) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(hash, user_id) DO UPDATE SET private = excluded.private, staged = 0,
             created = excluded.created",
        params![hash.as_bytes().as_slice(), user, private as i64, now()],
    )?;
    Ok(())
}

/// Whether `user` may read `hash` directly. Devices will add more ways to
/// get access; for now only uploaders can.
/// Whether `user` may read a blob without naming a device: they uploaded
/// it, or it is a file of a public device or of one of their own.
pub fn can_read_blob(c: &Connection, hash: &BlobHash, user: &str) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM blob_refs WHERE hash = ?1 AND user_id = ?2
         UNION ALL
         SELECT 1 FROM device_files f JOIN devices d ON d.id = f.device_id
         WHERE f.hash = ?1 AND (d.visibility = 'public' OR d.owner = ?2)
         UNION ALL
         SELECT 1 FROM device_files f
         JOIN device_shares s ON s.device_id = f.device_id
         JOIN group_members m ON m.group_id = s.group_id
         WHERE f.hash = ?1 AND m.user_id = ?2
         UNION ALL
         SELECT 1 FROM device_record_photos p JOIN devices d ON d.id = p.device_id
         WHERE p.hash = ?1 AND (d.visibility = 'public' OR d.owner = ?2)
         LIMIT 1",
        params![hash.as_bytes().as_slice(), user],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Whether moderators blocked a file.
pub fn is_blocked(c: &Connection, hash: &BlobHash) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM blocked_blobs WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// The first blocked file among `hashes`, if any.
pub fn first_blocked<'a>(
    c: &Connection,
    hashes: impl IntoIterator<Item = &'a BlobHash>,
) -> Result<Option<BlobHash>, DbError> {
    for h in hashes {
        if is_blocked(c, h)? {
            return Ok(Some(*h));
        }
    }
    Ok(None)
}

/// Public devices and the people behind public content.
pub fn public_stats(c: &Connection) -> Result<(u64, u64), DbError> {
    let devices: i64 = c.query_row(
        "SELECT COUNT(*) FROM devices WHERE visibility = 'public'",
        [],
        |r| r.get(0),
    )?;
    let people: i64 = c.query_row(
        "SELECT COUNT(*) FROM (
             SELECT owner FROM devices WHERE visibility = 'public' AND owner IS NOT NULL
             UNION
             SELECT k.user_id FROM device_credits k
             JOIN devices d ON d.id = k.device_id WHERE d.visibility = 'public')",
        [],
        |r| r.get(0),
    )?;
    Ok((devices as u64, people as u64))
}

/// Whether a blob is a file of some public device.
pub fn is_public_blob(c: &Connection, hash: &BlobHash) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM device_files f JOIN devices d ON d.id = f.device_id
         WHERE f.hash = ?1 AND d.visibility = 'public'
         UNION ALL
         SELECT 1 FROM device_record_photos p JOIN devices d ON d.id = p.device_id
         WHERE p.hash = ?1 AND d.visibility = 'public'
         LIMIT 1",
        [hash.as_bytes().as_slice()],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Whether a blob is a file of `device` and that device is readable by
/// `user` (`None`: someone not signed in): public or unlisted, or theirs.
pub fn blob_in_device(
    c: &Connection,
    hash: &BlobHash,
    device: &str,
    user: Option<&str>,
) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM devices d
         WHERE d.id = ?2
           AND (d.id IN (SELECT device_id FROM device_files WHERE hash = ?1)
                OR d.id IN (SELECT device_id FROM device_record_photos WHERE hash = ?1))
           AND (d.visibility IN ('public', 'unlisted') OR d.owner = ?3
                OR d.id IN (SELECT s.device_id FROM device_shares s
                            JOIN group_members m ON m.group_id = s.group_id
                            WHERE m.user_id = ?3))",
        params![hash.as_bytes().as_slice(), device, user],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

// ---- devices ------------------------------------------------------------

/// A stored device.
#[derive(Debug, Clone)]
pub struct DeviceRow {
    pub device: freebv_api::device::Device,
    pub visibility: freebv_api::device::Visibility,
    pub owner_id: Option<String>,
    pub owner_name: String,
    /// Filled by [`device_for`]: `Some(can_edit)` when the viewer gets
    /// access through a group share.
    pub shared: Option<bool>,
}

fn device_from_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, Option<String>, String)> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get::<_, Option<String>>(3)?.unwrap_or_default(),
    ))
}

fn parse_device(
    (json, vis, owner_id, owner_name): (String, String, Option<String>, String),
) -> Result<DeviceRow, DbError> {
    Ok(DeviceRow {
        device: serde_json::from_str(&json).map_err(|e| DbError::Corrupt(e.to_string()))?,
        visibility: freebv_api::device::Visibility::parse(&vis)
            .ok_or_else(|| DbError::Corrupt(format!("visibility {vis:?}")))?,
        owner_id,
        owner_name,
        shared: None,
    })
}

/// [`device`], with the group access of `viewer` filled in.
pub fn device_for(
    c: &Connection,
    id: &str,
    viewer: Option<&str>,
) -> Result<Option<DeviceRow>, DbError> {
    let Some(mut row) = device(c, id)? else {
        return Ok(None);
    };
    if let Some(v) = viewer {
        row.shared = shared_access(c, id, v)?;
    }
    Ok(Some(row))
}

const DEVICE_COLS: &str = "d.json, d.visibility, d.owner, u.username \
    FROM devices d LEFT JOIN users u ON u.id = d.owner";

pub fn device(c: &Connection, id: &str) -> Result<Option<DeviceRow>, DbError> {
    c.query_row(
        &format!("SELECT {DEVICE_COLS} WHERE d.id = ?1"),
        [id],
        device_from_row,
    )
    .optional()?
    .map(parse_device)
    .transpose()
}

/// Adds or replaces a device and its file list.
/// [`put_device`], unless it would take the owner past the space for
/// private files. Returns false, with nothing saved, if so.
pub fn put_device_if_space(
    c: &mut Connection,
    d: &freebv_api::device::Device,
    visibility: freebv_api::device::Visibility,
    owner: Option<&str>,
) -> Result<bool, DbError> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let Some(owner) = owner else {
        put_device_in(&tx, d, visibility, None)?;
        tx.commit()?;
        return Ok(true);
    };
    let before = private_files_used(&tx, owner)?;
    put_device_in(&tx, d, visibility, Some(owner))?;
    let after = private_files_used(&tx, owner)?;
    if after > before {
        if let Some(u) = user_by_id(&tx, owner)? {
            let quota = u
                .private_files_quota
                .unwrap_or(settings(&tx)?.private_files_quota)
                .saturating_add(u.bonus_bytes);
            if after > quota {
                return Ok(false);
            }
        }
    }
    tx.commit()?;
    Ok(true)
}

pub fn put_device(
    c: &mut Connection,
    d: &freebv_api::device::Device,
    visibility: freebv_api::device::Visibility,
    owner: Option<&str>,
) -> Result<(), DbError> {
    let tx = c.transaction()?;
    put_device_in(&tx, d, visibility, owner)?;
    tx.commit()?;
    Ok(())
}

/// [`put_device`] inside a transaction the caller holds.
pub fn put_device_in(
    tx: &Connection,
    d: &freebv_api::device::Device,
    visibility: freebv_api::device::Visibility,
    owner: Option<&str>,
) -> Result<(), DbError> {
    let json = serde_json::to_string(d).map_err(|e| DbError::Corrupt(e.to_string()))?;
    let id = d.id.to_string();
    tx.execute(
        "INSERT INTO devices (id, owner, visibility, search, json, updated_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET owner = ?2, visibility = ?3, search = ?4,
             json = ?5, updated_ms = ?6",
        params![
            id,
            owner,
            visibility.as_str(),
            freebv_api::device::search_text(d),
            json,
            d.meta.updated_ms as i64
        ],
    )?;
    tx.execute("DELETE FROM device_files WHERE device_id = ?1", [&id])?;
    for f in &d.files {
        tx.execute(
            "INSERT INTO device_files (device_id, hash) VALUES (?1, ?2)",
            params![id, f.blob.as_bytes().as_slice()],
        )?;
    }
    Ok(())
}

pub fn delete_device(c: &Connection, id: &str) -> Result<bool, DbError> {
    Ok(c.execute("DELETE FROM devices WHERE id = ?1", [id])? > 0)
}

/// Devices `viewer` may list, newest change first: public ones and their
/// own (only their own with `mine`). `words` must all appear in the search
/// text. `after` is the (updated_ms, id) of the last row of the previous
/// page.
pub fn list_devices(
    c: &Connection,
    viewer: Option<&str>,
    mine: bool,
    words: &[String],
    after: Option<(i64, String)>,
    limit: u32,
) -> Result<Vec<DeviceRow>, DbError> {
    let mut sql = format!("SELECT {DEVICE_COLS} WHERE ");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    let arg = |v: rusqlite::types::Value, args: &mut Vec<_>| {
        args.push(v);
        format!("?{}", args.len())
    };
    use rusqlite::types::Value as V;
    let me = viewer.map(|v| V::Text(v.to_owned())).unwrap_or(V::Null);
    if mine {
        let p = arg(me, &mut args);
        sql += &format!("d.owner = {p}");
    } else {
        let p = arg(me, &mut args);
        sql += &format!(
            "(d.visibility = 'public' OR d.owner = {p} OR {})",
            shared_with(&p)
        );
    }
    for w in words {
        let esc = w
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let p = arg(V::Text(format!("%{esc}%")), &mut args);
        sql += &format!(" AND d.search LIKE {p} ESCAPE '\\'");
    }
    if let Some((t, id)) = after {
        let pt = arg(V::Integer(t), &mut args);
        let pi = arg(V::Text(id), &mut args);
        sql += &format!(" AND (d.updated_ms < {pt} OR (d.updated_ms = {pt} AND d.id < {pi}))");
    }
    let pl = arg(V::Integer(i64::from(limit)), &mut args);
    sql += &format!(" ORDER BY d.updated_ms DESC, d.id DESC LIMIT {pl}");
    let mut st = c.prepare(&sql)?;
    let rows = st
        .query_map(rusqlite::params_from_iter(args), device_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter().map(parse_device).collect()
}

/// Bytes of private files a user holds (original sizes): private uploads,
/// and files of their private devices that are not public anyway.
pub fn private_files_used(c: &Connection, user: &str) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(b.size), 0) FROM blobs b WHERE b.hash IN (
             SELECT r.hash FROM blob_refs r WHERE r.user_id = ?1 AND r.private = 1
             UNION
             SELECT f.hash FROM devices d JOIN device_files f ON f.device_id = d.id
             WHERE d.owner = ?1 AND d.visibility = 'private' AND NOT EXISTS (
                 SELECT 1 FROM device_files g JOIN devices e ON e.id = g.device_id
                 WHERE g.hash = f.hash AND e.visibility = 'public'))",
        [user],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

// ---- audit --------------------------------------------------------------

pub fn audit(
    c: &Connection,
    actor: Option<&str>,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO audit (at, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now(), actor, action, target, detail],
    )?;
    Ok(())
}

// ---- users and sessions -------------------------------------------------

/// A user row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub private_files_quota: Option<u64>,
    pub private_notes_quota: Option<u64>,
    pub bonus_bytes: u64,
    pub suspended: bool,
    pub trusted: bool,
    pub created: i64,
    pub totp_enabled: bool,
}

const USER_COLS: &str = "id, username, password_hash, role, private_files_quota, \
    private_notes_quota, bonus_bytes, suspended, trusted, created, totp_enabled";

fn user_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
    Ok(UserRow {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        role: r.get(3)?,
        private_files_quota: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        private_notes_quota: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        bonus_bytes: r.get::<_, i64>(6)? as u64,
        suspended: r.get::<_, i64>(7)? != 0,
        trusted: r.get::<_, i64>(8)? != 0,
        created: r.get(9)?,
        totp_enabled: r.get::<_, i64>(10)? != 0,
    })
}

pub fn user_count(c: &Connection) -> Result<u64, DbError> {
    Ok(c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))? as u64)
}

pub fn user_by_name(c: &Connection, name: &str) -> Result<Option<UserRow>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE username = ?1"),
        [name],
        user_from_row,
    )
    .optional()?)
}

pub fn user_by_id(c: &Connection, id: &str) -> Result<Option<UserRow>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
        [id],
        user_from_row,
    )
    .optional()?)
}

pub fn users(c: &Connection) -> Result<Vec<UserRow>, DbError> {
    let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY username"))?;
    let v = st.query_map([], user_from_row)?.collect::<Result<_, _>>()?;
    Ok(v)
}

/// Inserts a user. Returns false if the username is taken.
pub fn insert_user(c: &Connection, u: &UserRow) -> Result<bool, DbError> {
    let n = c.execute(
        "INSERT OR IGNORE INTO users (id, username, password_hash, role, created)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![u.id, u.username, u.password_hash, u.role, u.created],
    )?;
    Ok(n == 1)
}

pub fn update_user(c: &Connection, u: &UserRow) -> Result<(), DbError> {
    c.execute(
        "UPDATE users SET password_hash = ?2, role = ?3, private_files_quota = ?4,
            private_notes_quota = ?5, bonus_bytes = ?6, suspended = ?7, trusted = ?8
         WHERE id = ?1",
        params![
            u.id,
            u.password_hash,
            u.role,
            u.private_files_quota.map(|v| v as i64),
            u.private_notes_quota.map(|v| v as i64),
            u.bonus_bytes as i64,
            u.suspended as i64,
            u.trusted as i64
        ],
    )?;
    Ok(())
}

/// Users whose role holds `perm` and who are not suspended.
pub fn active_users_with(c: &Connection, perm: &str) -> Result<u64, DbError> {
    let mut n = 0;
    for r in roles(c)? {
        if r.allows(perm) {
            n += c.query_row(
                "SELECT COUNT(*) FROM users WHERE role = ?1 AND suspended = 0",
                [&r.name],
                |row| row.get::<_, i64>(0),
            )? as u64;
        }
    }
    Ok(n)
}

pub fn users_in_role(c: &Connection, role: &str) -> Result<u64, DbError> {
    Ok(
        c.query_row("SELECT COUNT(*) FROM users WHERE role = ?1", [role], |r| {
            r.get::<_, i64>(0)
        })? as u64,
    )
}

pub fn delete_role(c: &Connection, name: &str) -> Result<bool, DbError> {
    Ok(c.execute("DELETE FROM roles WHERE name = ?1 AND builtin = 0", [name])? == 1)
}

pub fn insert_session(
    c: &Connection,
    token_hash: &[u8; 32],
    user: &str,
    device: &str,
) -> Result<(), DbError> {
    let t = now();
    c.execute(
        "INSERT INTO sessions (token_hash, user_id, device_name, created, last_used)
         VALUES (?1, ?2, ?3, ?4, ?4)",
        params![token_hash.as_slice(), user, device, t],
    )?;
    Ok(())
}

/// A session: its user, when it was last used, and when a two-factor code
/// was last checked on it.
pub fn session(
    c: &Connection,
    token_hash: &[u8; 32],
) -> Result<Option<(UserRow, i64, Option<i64>)>, DbError> {
    let cols = USER_COLS
        .split(", ")
        .map(|col| format!("u.{}", col.trim()))
        .collect::<Vec<_>>();
    Ok(c.query_row(
        &format!(
            "SELECT {}, s.last_used, s.mfa_at FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1",
            cols.join(", ")
        ),
        [token_hash.as_slice()],
        |r| {
            Ok((
                user_from_row(r)?,
                r.get::<_, i64>(11)?,
                r.get::<_, Option<i64>>(12)?,
            ))
        },
    )
    .optional()?)
}

pub fn touch_session(c: &Connection, token_hash: &[u8; 32]) -> Result<(), DbError> {
    c.execute(
        "UPDATE sessions SET last_used = ?2 WHERE token_hash = ?1",
        params![token_hash.as_slice(), now()],
    )?;
    Ok(())
}

pub fn delete_session(c: &Connection, token_hash: &[u8; 32]) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        [token_hash.as_slice()],
    )?;
    Ok(())
}

pub fn delete_user_sessions(c: &Connection, user: &str) -> Result<(), DbError> {
    c.execute("DELETE FROM sessions WHERE user_id = ?1", [user])?;
    Ok(())
}

pub fn last_seen(c: &Connection, user: &str) -> Result<Option<i64>, DbError> {
    Ok(c.query_row(
        "SELECT MAX(last_used) FROM sessions WHERE user_id = ?1",
        [user],
        |r| r.get(0),
    )?)
}

pub fn audit_entries(
    c: &Connection,
    before: Option<i64>,
    limit: u32,
) -> Result<Vec<freebv_api::admin::AuditEntry>, DbError> {
    let mut st = c.prepare(
        "SELECT id, at, actor, action, target, detail FROM audit
         WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let v = st
        .query_map(params![before.unwrap_or(i64::MAX), limit], |r| {
            Ok(freebv_api::admin::AuditEntry {
                id: r.get(0)?,
                at: r.get(1)?,
                actor: r.get(2)?,
                action: r.get(3)?,
                target: r.get(4)?,
                detail: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

// ---- invites and join requests ------------------------------------------

use freebv_api::join::{Invite, JoinRequest, JoinState};

fn invite_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Invite> {
    Ok(Invite {
        id: r.get(0)?,
        created_by: r.get(1)?,
        role: r.get(2)?,
        uses_left: r.get::<_, i64>(3)? as u32,
        expires: r.get(4)?,
        created: r.get(5)?,
        needs_approval: r.get::<_, i64>(6)? != 0,
        note: r.get(7)?,
    })
}

const INVITE_COLS: &str = "id, created_by, role, uses_left, expires, created, needs_approval, note";

pub fn insert_invite(c: &Connection, inv: &Invite, token_hash: &[u8; 32]) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO invites (id, token_hash, created_by, role, uses_left, expires, created,
            needs_approval, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            inv.id,
            token_hash.as_slice(),
            inv.created_by,
            inv.role,
            inv.uses_left as i64,
            inv.expires,
            inv.created,
            inv.needs_approval as i64,
            inv.note
        ],
    )?;
    Ok(())
}

pub fn invite_by_token(c: &Connection, token_hash: &[u8; 32]) -> Result<Option<Invite>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {INVITE_COLS} FROM invites WHERE token_hash = ?1"),
        [token_hash.as_slice()],
        invite_from_row,
    )
    .optional()?)
}

pub fn invite_by_id(c: &Connection, id: &str) -> Result<Option<Invite>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {INVITE_COLS} FROM invites WHERE id = ?1"),
        [id],
        invite_from_row,
    )
    .optional()?)
}

/// Invites, newest first; only `creator`'s when given.
pub fn invites(c: &Connection, creator: Option<&str>) -> Result<Vec<Invite>, DbError> {
    let mut st = c.prepare(&format!(
        "SELECT {INVITE_COLS} FROM invites WHERE ?1 IS NULL OR created_by = ?1 ORDER BY created DESC"
    ))?;
    let v = st
        .query_map([creator], invite_from_row)?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

pub fn invites_created_since(c: &Connection, user: &str, since: i64) -> Result<u64, DbError> {
    Ok(c.query_row(
        "SELECT COUNT(*) FROM invites WHERE created_by = ?1 AND created >= ?2",
        params![user, since],
        |r| r.get::<_, i64>(0),
    )? as u64)
}

/// Uses one of an invite's uses. False if none are left.
pub fn use_invite(c: &Connection, id: &str) -> Result<bool, DbError> {
    Ok(c.execute(
        "UPDATE invites SET uses_left = uses_left - 1 WHERE id = ?1 AND uses_left > 0",
        [id],
    )? == 1)
}

pub fn delete_invite(c: &Connection, id: &str) -> Result<(), DbError> {
    c.execute("DELETE FROM invites WHERE id = ?1", [id])?;
    Ok(())
}

/// A pending join request with this username exists.
pub fn username_pending(c: &Connection, name: &str) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM join_requests WHERE username = ?1 AND state = 'pending'",
        [name],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Everything about a join request, including what the public type leaves out.
#[derive(Debug, Clone)]
pub struct JoinRow {
    pub public: JoinRequest,
    pub password_hash: String,
    pub role: String,
    pub message: String,
}

fn state_str(s: JoinState) -> &'static str {
    match s {
        JoinState::Pending => "pending",
        JoinState::Approved => "approved",
        JoinState::Declined => "declined",
    }
}

fn parse_state(s: &str) -> JoinState {
    match s {
        "approved" => JoinState::Approved,
        "declined" => JoinState::Declined,
        _ => JoinState::Pending,
    }
}

const JOIN_COLS: &str =
    "id, username, answers, note, invited_by, state, created, password_hash, role, message";

fn join_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JoinRow> {
    let answers: String = r.get(2)?;
    Ok(JoinRow {
        public: JoinRequest {
            id: r.get(0)?,
            username: r.get(1)?,
            answers: serde_json::from_str(&answers).unwrap_or_default(),
            note: r.get(3)?,
            invited_by: r.get(4)?,
            state: parse_state(&r.get::<_, String>(5)?),
            created: r.get(6)?,
        },
        password_hash: r.get(7)?,
        role: r.get(8)?,
        message: r.get(9)?,
    })
}

pub fn insert_join(c: &Connection, j: &JoinRow, check_hash: &[u8; 32]) -> Result<(), DbError> {
    let answers =
        serde_json::to_string(&j.public.answers).map_err(|e| DbError::Corrupt(e.to_string()))?;
    c.execute(
        "INSERT INTO join_requests (id, check_hash, username, password_hash, answers, note,
            invited_by, role, state, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9)",
        params![
            j.public.id,
            check_hash.as_slice(),
            j.public.username,
            j.password_hash,
            answers,
            j.public.note,
            j.public.invited_by,
            j.role,
            j.public.created
        ],
    )?;
    Ok(())
}

pub fn join_by_check(c: &Connection, check_hash: &[u8; 32]) -> Result<Option<JoinRow>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {JOIN_COLS} FROM join_requests WHERE check_hash = ?1"),
        [check_hash.as_slice()],
        join_from_row,
    )
    .optional()?)
}

pub fn join_by_id(c: &Connection, id: &str) -> Result<Option<JoinRow>, DbError> {
    Ok(c.query_row(
        &format!("SELECT {JOIN_COLS} FROM join_requests WHERE id = ?1"),
        [id],
        join_from_row,
    )
    .optional()?)
}

pub fn joins(c: &Connection, state: Option<JoinState>) -> Result<Vec<JoinRow>, DbError> {
    let mut st = c.prepare(&format!(
        "SELECT {JOIN_COLS} FROM join_requests WHERE ?1 IS NULL OR state = ?1 ORDER BY created LIMIT 500"
    ))?;
    let v = st
        .query_map([state.map(state_str)], join_from_row)?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

pub fn decide_join(
    c: &Connection,
    id: &str,
    state: JoinState,
    message: &str,
    by: &str,
) -> Result<(), DbError> {
    c.execute(
        "UPDATE join_requests SET state = ?2, message = ?3, decided = ?4, decided_by = ?5,
            password_hash = '' WHERE id = ?1",
        params![id, state_str(state), message, now(), by],
    )?;
    Ok(())
}

// ---- two-factor ---------------------------------------------------------

/// The user's TOTP secret (pending or active) and last accepted step.
pub fn totp(c: &Connection, user: &str) -> Result<(Option<Vec<u8>>, u64), DbError> {
    Ok(c.query_row(
        "SELECT totp_secret, totp_last_step FROM users WHERE id = ?1",
        [user],
        |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, i64>(1)? as u64)),
    )?)
}

pub fn set_totp(
    c: &Connection,
    user: &str,
    secret: Option<&[u8]>,
    enabled: bool,
) -> Result<(), DbError> {
    c.execute(
        "UPDATE users SET totp_secret = ?2, totp_enabled = ?3, totp_last_step = 0 WHERE id = ?1",
        params![user, secret, enabled as i64],
    )?;
    Ok(())
}

/// Marks a code's time step as used. Returns false if that or a later one
/// was used already, also when two requests send the same code at once.
pub fn use_totp_step(c: &Connection, user: &str, step: u64) -> Result<bool, DbError> {
    let n = c.execute(
        "UPDATE users SET totp_last_step = ?2 WHERE id = ?1 AND totp_last_step < ?2",
        params![user, step as i64],
    )?;
    Ok(n == 1)
}

pub fn set_session_mfa(c: &Connection, token_hash: &[u8; 32]) -> Result<(), DbError> {
    c.execute(
        "UPDATE sessions SET mfa_at = ?2 WHERE token_hash = ?1",
        params![token_hash.as_slice(), now()],
    )?;
    Ok(())
}

// ---- extraction and search index -----------------------------------------

/// Queues a device for the search index, and its boardviews and PDFs for
/// reading.
pub fn queue_device(c: &Connection, d: &freebv_api::device::Device) -> Result<(), DbError> {
    c.execute(
        "INSERT OR IGNORE INTO index_queue (device_id) VALUES (?1)",
        [d.id.to_string()],
    )?;
    queue_extracts(c, &d.files)
}

/// Queues boardviews and PDFs for the sandboxed parser.
pub fn queue_extracts(
    c: &Connection,
    files: &[freebv_api::device::DeviceFile],
) -> Result<(), DbError> {
    use crate::extract::Kind;
    for f in files {
        let kind = if f.kind == freebv_api::device::FileKind::Boardview {
            Kind::Boardview
        } else if f.kind.is_pdf() {
            Kind::Pdf
        } else {
            continue;
        };
        let ext = f
            .name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .filter(|e| e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
            .unwrap_or_default();
        // A file that could not be read is tried again when it is listed as
        // something else: the kind or the name's ending may have been wrong.
        c.execute(
            "INSERT INTO extracts (hash, kind, ext, state, updated)
             VALUES (?1, ?2, ?3, 'pending', ?4)
             ON CONFLICT(hash) DO UPDATE SET kind = ?2, ext = ?3, state = 'pending',
                 error = NULL, updated = ?4
             WHERE state = 'failed' AND (kind != ?2 OR ext != ?3)",
            params![f.blob.as_bytes().as_slice(), kind.as_str(), ext, now()],
        )?;
    }
    Ok(())
}

/// Queues a removed device so its search entry goes too.
pub fn queue_device_id(c: &Connection, id: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT OR IGNORE INTO index_queue (device_id) VALUES (?1)",
        [id],
    )?;
    Ok(())
}

/// Queues every device (after the index was rebuilt).
pub fn queue_all_devices(c: &Connection) -> Result<(), DbError> {
    c.execute(
        "INSERT OR IGNORE INTO index_queue (device_id) SELECT id FROM devices",
        [],
    )?;
    Ok(())
}

/// Files waiting to be read: (hash, kind, extension).
pub fn pending_extracts(
    c: &Connection,
    n: usize,
) -> Result<Vec<(BlobHash, crate::extract::Kind, String)>, DbError> {
    let mut st = c.prepare(
        "SELECT hash, kind, ext FROM extracts WHERE state = 'pending' ORDER BY updated LIMIT ?1",
    )?;
    let rows = st
        .query_map([n as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(h, k, e)| {
            let h: [u8; 32] = h
                .try_into()
                .map_err(|_| DbError::Corrupt("extract hash".into()))?;
            let k = crate::extract::Kind::parse(&k)
                .ok_or_else(|| DbError::Corrupt(format!("extract kind {k:?}")))?;
            Ok((BlobHash::from_bytes(h), k, e))
        })
        .collect()
}

pub fn pending_extract_count(c: &Connection) -> Result<u32, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM extracts WHERE state = 'pending'",
        [],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

/// Records what reading a file gave, and queues the devices using it.
pub fn set_extract(
    c: &Connection,
    hash: &BlobHash,
    res: Result<&crate::extract::Summary, &str>,
) -> Result<(), DbError> {
    let h = hash.as_bytes().as_slice();
    match res {
        Ok(s) => {
            let j = serde_json::to_string(s).map_err(|e| DbError::Corrupt(e.to_string()))?;
            c.execute(
                "UPDATE extracts SET state = 'done', summary = ?2, error = NULL, updated = ?3
                 WHERE hash = ?1",
                params![h, j, now()],
            )?;
        }
        Err(e) => {
            c.execute(
                "UPDATE extracts SET state = 'failed', summary = NULL, error = ?2, updated = ?3
                 WHERE hash = ?1",
                params![h, e, now()],
            )?;
        }
    }
    c.execute(
        "INSERT OR IGNORE INTO index_queue (device_id)
         SELECT device_id FROM device_files WHERE hash = ?1",
        [h],
    )?;
    Ok(())
}

/// The summary of a file that has been read.
/// `left` is how many more bytes of summaries the caller wants to read;
/// one that doesn't fit is skipped, so a device with many large files
/// can't tie up a search or fill the memory.
pub fn extract_summary(
    c: &Connection,
    hash: &BlobHash,
    left: &mut usize,
) -> Result<Option<crate::extract::Summary>, DbError> {
    let size: Option<i64> = c
        .query_row(
            "SELECT octet_length(summary) FROM extracts WHERE hash = ?1 AND state = 'done'",
            [hash.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    match size.and_then(|n| left.checked_sub(n.max(0) as usize)) {
        Some(rest) => *left = rest,
        None => return Ok(None),
    }
    let j: Option<Option<String>> = c
        .query_row(
            "SELECT summary FROM extracts WHERE hash = ?1 AND state = 'done'",
            [hash.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    j.flatten()
        .map(|j| serde_json::from_str(&j).map_err(|e| DbError::Corrupt(e.to_string())))
        .transpose()
}

/// Up to `n` devices waiting for the index.
pub fn index_queue(c: &Connection, n: usize) -> Result<Vec<String>, DbError> {
    let mut st = c.prepare("SELECT device_id FROM index_queue LIMIT ?1")?;
    let v = st
        .query_map([n as i64], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(v)
}

pub fn unqueue_index(c: &Connection, id: &str) -> Result<(), DbError> {
    c.execute("DELETE FROM index_queue WHERE device_id = ?1", [id])?;
    Ok(())
}

// ---- synced records -------------------------------------------------------

/// A stored record: its board, kind and JSON.
pub struct RecordRow {
    pub seq: u64,
    pub board: BlobHash,
    pub kind: String,
    pub body: String,
}

/// Bytes the user's synced records take.
pub fn records_used(c: &Connection, owner: &str) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(octet_length(body)), 0) FROM records WHERE owner_id = ?1",
        [owner],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// The user's copy of record `id`: (kind, JSON).
pub fn record(c: &Connection, owner: &str, id: &str) -> Result<Option<(String, String)>, DbError> {
    Ok(c.query_row(
        "SELECT kind, body FROM records WHERE owner_id = ?1 AND id = ?2",
        [owner, id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

/// Stores a record, giving it the next change number.
pub fn put_record(
    c: &Connection,
    owner: &str,
    id: &str,
    board: &BlobHash,
    kind: &str,
    body: &str,
    updated_ms: u64,
) -> Result<(), DbError> {
    let seq: i64 = c.query_row("UPDATE sync_seq SET n = n + 1 RETURNING n", [], |r| {
        r.get(0)
    })?;
    c.execute(
        "INSERT INTO records (owner_id, id, board, kind, body, updated_ms, seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(owner_id, id) DO UPDATE SET board = excluded.board,
             body = excluded.body, updated_ms = excluded.updated_ms, seq = excluded.seq",
        params![
            owner,
            id,
            board.as_bytes().as_slice(),
            kind,
            body,
            updated_ms as i64,
            seq
        ],
    )?;
    Ok(())
}

/// The user's records changed after `since`, oldest change first.
pub fn records_since(
    c: &Connection,
    owner: &str,
    since: u64,
    limit: usize,
) -> Result<Vec<RecordRow>, DbError> {
    let mut st = c.prepare(
        "SELECT seq, board, kind, body FROM records
         WHERE owner_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
    )?;
    let rows = st
        .query_map(params![owner, since as i64, limit as i64], |r| {
            let board: Vec<u8> = r.get(1)?;
            Ok((r.get::<_, i64>(0)?, board, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(seq, board, kind, body)| {
            let b: [u8; 32] = board
                .try_into()
                .map_err(|_| DbError::Corrupt("record board hash".into()))?;
            Ok(RecordRow {
                seq: seq as u64,
                board: BlobHash::from_bytes(b),
                kind,
                body,
            })
        })
        .collect()
}

// ---- groups -------------------------------------------------------------

pub struct GroupRow {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub owner_name: String,
}

pub fn group(c: &Connection, id: &str) -> Result<Option<GroupRow>, DbError> {
    Ok(c.query_row(
        "SELECT g.id, g.name, g.owner_id, u.username FROM groups g
             JOIN users u ON u.id = g.owner_id WHERE g.id = ?1",
        [id],
        |r| {
            Ok(GroupRow {
                id: r.get(0)?,
                name: r.get(1)?,
                owner_id: r.get(2)?,
                owner_name: r.get(3)?,
            })
        },
    )
    .optional()?)
}

/// Groups `user` is in, by name.
pub fn groups_of(c: &Connection, user: &str) -> Result<Vec<GroupRow>, DbError> {
    let mut st = c.prepare(
        "SELECT g.id, g.name, g.owner_id, u.username FROM groups g
         JOIN group_members m ON m.group_id = g.id
         JOIN users u ON u.id = g.owner_id
         WHERE m.user_id = ?1 ORDER BY g.name, g.id",
    )?;
    let v = st
        .query_map([user], |r| {
            Ok(GroupRow {
                id: r.get(0)?,
                name: r.get(1)?,
                owner_id: r.get(2)?,
                owner_name: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// Ids of the groups `user` is in.
pub fn group_ids_of(c: &Connection, user: &str) -> Result<Vec<String>, DbError> {
    let mut st = c.prepare("SELECT group_id FROM group_members WHERE user_id = ?1")?;
    let v = st
        .query_map([user], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(v)
}

pub fn groups_owned(c: &Connection, user: &str) -> Result<usize, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM groups WHERE owner_id = ?1",
        [user],
        |r| r.get(0),
    )?;
    Ok(n as usize)
}

pub fn insert_group(c: &Connection, id: &str, name: &str, owner: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO groups (id, name, owner_id, created) VALUES (?1, ?2, ?3, ?4)",
        params![id, name, owner, now()],
    )?;
    set_member(c, id, owner, true)
}

pub fn rename_group(c: &Connection, id: &str, name: &str) -> Result<(), DbError> {
    c.execute(
        "UPDATE groups SET name = ?2 WHERE id = ?1",
        params![id, name],
    )?;
    Ok(())
}

/// Deletes a group; returns the devices that were shared with it.
pub fn delete_group(c: &Connection, id: &str) -> Result<Vec<String>, DbError> {
    let mut st = c.prepare("SELECT device_id FROM device_shares WHERE group_id = ?1")?;
    let devices = st
        .query_map([id], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    c.execute("DELETE FROM groups WHERE id = ?1", [id])?;
    Ok(devices)
}

/// Members of a group: (user id, username, manager), by name.
pub fn members(c: &Connection, group: &str) -> Result<Vec<(String, String, bool)>, DbError> {
    let mut st = c.prepare(
        "SELECT u.id, u.username, m.manager FROM group_members m
         JOIN users u ON u.id = m.user_id WHERE m.group_id = ?1 ORDER BY u.username",
    )?;
    let v = st
        .query_map([group], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// `Some(manager)` when `user` is in `group`.
pub fn membership(c: &Connection, group: &str, user: &str) -> Result<Option<bool>, DbError> {
    Ok(c.query_row(
        "SELECT manager FROM group_members WHERE group_id = ?1 AND user_id = ?2",
        [group, user],
        |r| r.get::<_, i64>(0),
    )
    .optional()?
    .map(|m| m != 0))
}

pub fn set_member(c: &Connection, group: &str, user: &str, manager: bool) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO group_members (group_id, user_id, manager) VALUES (?1, ?2, ?3)
         ON CONFLICT(group_id, user_id) DO UPDATE SET manager = excluded.manager",
        params![group, user, manager as i64],
    )?;
    Ok(())
}

pub fn remove_member(c: &Connection, group: &str, user: &str) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2",
        [group, user],
    )?;
    Ok(())
}

pub fn member_count(c: &Connection, group: &str) -> Result<usize, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM group_members WHERE group_id = ?1",
        [group],
        |r| r.get(0),
    )?;
    Ok(n as usize)
}

/// `Some(can_edit)` when `device` is shared with a group `user` is in
/// (editing wins if several groups give access).
pub fn shared_access(c: &Connection, device: &str, user: &str) -> Result<Option<bool>, DbError> {
    let v: Option<i64> = c.query_row(
        "SELECT MAX(s.can_edit) FROM device_shares s
         JOIN group_members m ON m.group_id = s.group_id
         WHERE s.device_id = ?1 AND m.user_id = ?2",
        [device, user],
        |r| r.get(0),
    )?;
    Ok(v.map(|x| x != 0))
}

/// Groups a device is shared with: (group id, name, can_edit).
pub fn device_shares(c: &Connection, device: &str) -> Result<Vec<(String, String, bool)>, DbError> {
    let mut st = c.prepare(
        "SELECT g.id, g.name, s.can_edit FROM device_shares s
         JOIN groups g ON g.id = s.group_id WHERE s.device_id = ?1 ORDER BY g.name",
    )?;
    let v = st
        .query_map([device], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

pub fn set_share(c: &Connection, device: &str, group: &str, can_edit: bool) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO device_shares (device_id, group_id, can_edit) VALUES (?1, ?2, ?3)
         ON CONFLICT(device_id, group_id) DO UPDATE SET can_edit = excluded.can_edit",
        params![device, group, can_edit as i64],
    )?;
    Ok(())
}

pub fn remove_share(c: &Connection, device: &str, group: &str) -> Result<bool, DbError> {
    Ok(c.execute(
        "DELETE FROM device_shares WHERE device_id = ?1 AND group_id = ?2",
        [device, group],
    )? > 0)
}
