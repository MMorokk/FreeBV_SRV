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
const MIGRATIONS: &[&str] = &[r#"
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
"#];

/// The database.
#[derive(Clone, Debug)]
pub struct Db {
    pool: Pool,
}

fn configure(c: &mut Connection) -> rusqlite::Result<()> {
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
         ON CONFLICT(hash, user_id) DO UPDATE SET private = excluded.private",
        params![hash.as_bytes().as_slice(), user, private as i64, now()],
    )?;
    Ok(())
}

/// Whether `user` may read `hash` directly. Devices will add more ways to
/// get access; for now only uploaders can.
pub fn can_read_blob(c: &Connection, hash: &BlobHash, user: &str) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM blob_refs WHERE hash = ?1 AND user_id = ?2",
        params![hash.as_bytes().as_slice(), user],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Bytes of private files a user holds (original sizes).
pub fn private_files_used(c: &Connection, user: &str) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(b.size), 0) FROM blob_refs r JOIN blobs b ON b.hash = r.hash
         WHERE r.user_id = ?1 AND r.private = 1",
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
