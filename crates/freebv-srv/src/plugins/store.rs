//! Plugin rows and each plugin's key-value store.

use freebv_plugin_host::server::Kv;
use rusqlite::{params, Connection, OptionalExtension};

use crate::db::{Db, DbError};

/// Bytes one plugin may keep in its key-value store.
pub const KV_CAP: u64 = 8 << 20;

/// A stored plugin.
#[derive(Debug, Clone)]
pub struct Row {
    pub id: String,
    pub kind: String,
    pub manifest: String,
    pub sha256: String,
    pub key: String,
    pub granted: Vec<String>,
    pub required: bool,
    pub enabled: bool,
    pub installed_at: i64,
    pub updated_at: i64,
}

const COLS: &str =
    "id, kind, manifest, sha256, key, granted, required, enabled, installed_at, updated_at";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Row, String)> {
    Ok((
        Row {
            id: r.get(0)?,
            kind: r.get(1)?,
            manifest: r.get(2)?,
            sha256: r.get(3)?,
            key: r.get(4)?,
            granted: Vec::new(),
            required: r.get(6)?,
            enabled: r.get(7)?,
            installed_at: r.get(8)?,
            updated_at: r.get(9)?,
        },
        r.get(5)?,
    ))
}

fn parse((mut r, granted): (Row, String)) -> Result<Row, DbError> {
    r.granted = serde_json::from_str(&granted).map_err(|e| DbError::Corrupt(e.to_string()))?;
    Ok(r)
}

pub fn list(c: &Connection) -> Result<Vec<Row>, DbError> {
    let mut st = c.prepare(&format!("SELECT {COLS} FROM plugins ORDER BY id"))?;
    let raw = st.query_map([], row)?.collect::<Result<Vec<_>, _>>()?;
    raw.into_iter().map(parse).collect()
}

pub fn get(c: &Connection, id: &str) -> Result<Option<Row>, DbError> {
    c.query_row(
        &format!("SELECT {COLS} FROM plugins WHERE id = ?1"),
        [id],
        row,
    )
    .optional()?
    .map(parse)
    .transpose()
}

pub fn package(c: &Connection, id: &str) -> Result<Option<Vec<u8>>, DbError> {
    Ok(
        c.query_row("SELECT package FROM plugins WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?,
    )
}

/// Adds or replaces a plugin's package, keeping its settings on update.
pub fn put(c: &Connection, r: &Row, package: &[u8]) -> Result<(), DbError> {
    let granted = serde_json::to_string(&r.granted).map_err(|e| DbError::Corrupt(e.to_string()))?;
    c.execute(
        "INSERT INTO plugins (id, kind, manifest, package, sha256, key, granted, required,
                              enabled, installed_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET kind = ?2, manifest = ?3, package = ?4, sha256 = ?5,
             key = ?6, granted = ?7, required = ?8, enabled = ?9, updated_at = ?11",
        params![
            r.id,
            r.kind,
            r.manifest,
            package,
            r.sha256,
            r.key,
            granted,
            r.required,
            r.enabled,
            r.installed_at,
            r.updated_at
        ],
    )?;
    Ok(())
}

pub fn set_flags(c: &Connection, r: &Row) -> Result<(), DbError> {
    let granted = serde_json::to_string(&r.granted).map_err(|e| DbError::Corrupt(e.to_string()))?;
    c.execute(
        "UPDATE plugins SET granted = ?2, required = ?3, enabled = ?4, updated_at = ?5
         WHERE id = ?1",
        params![r.id, granted, r.required, r.enabled, r.updated_at],
    )?;
    Ok(())
}

/// Removes a plugin and everything it kept.
pub fn delete(c: &Connection, id: &str) -> Result<bool, DbError> {
    c.execute("DELETE FROM plugin_kv WHERE plugin = ?1", [id])?;
    Ok(c.execute("DELETE FROM plugins WHERE id = ?1", [id])? > 0)
}

pub fn add_note(c: &Connection, submission: &str, plugin: &str, note: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT OR REPLACE INTO submission_plugin_notes (submission_id, plugin, note)
         VALUES (?1, ?2, ?3)",
        params![submission, plugin, note],
    )?;
    Ok(())
}

/// Forgets what plugins said about a submission.
pub fn clear_notes(c: &Connection, submission: &str) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM submission_plugin_notes WHERE submission_id = ?1",
        [submission],
    )?;
    Ok(())
}

/// `(plugin, note)` for a submission.
pub fn notes(c: &Connection, submission: &str) -> Result<Vec<(String, String)>, DbError> {
    let mut st = c.prepare(
        "SELECT plugin, note FROM submission_plugin_notes WHERE submission_id = ?1
         ORDER BY plugin",
    )?;
    let v = st
        .query_map([submission], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

/// One plugin's key-value store in the database.
pub struct DbKv {
    pub db: Db,
    pub plugin: String,
}

fn err(e: impl std::fmt::Display) -> String {
    tracing::warn!("plugin storage: {e}");
    "storage failed".to_owned()
}

impl Kv for DbKv {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let c = self.db.conn().map_err(err)?;
        c.query_row(
            "SELECT value FROM plugin_kv WHERE plugin = ?1 AND key = ?2",
            params![self.plugin, key],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<(), String> {
        let mut c = self.db.conn().map_err(err)?;
        let tx = c.transaction().map_err(err)?;
        let used: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(octet_length(key) + octet_length(value)), 0) FROM plugin_kv
                 WHERE plugin = ?1 AND key != ?2",
                params![self.plugin, key],
                |r| r.get(0),
            )
            .map_err(err)?;
        if used as u64 + (key.len() + value.len()) as u64 > KV_CAP {
            return Err(format!("storage is full ({} MiB)", KV_CAP >> 20));
        }
        tx.execute(
            "INSERT OR REPLACE INTO plugin_kv (plugin, key, value) VALUES (?1, ?2, ?3)",
            params![self.plugin, key, value],
        )
        .map_err(err)?;
        tx.commit().map_err(err)
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let c = self.db.conn().map_err(err)?;
        c.execute(
            "DELETE FROM plugin_kv WHERE plugin = ?1 AND key = ?2",
            params![self.plugin, key],
        )
        .map_err(err)?;
        Ok(())
    }

    fn keys(&self) -> Result<Vec<String>, String> {
        let c = self.db.conn().map_err(err)?;
        let mut st = c
            .prepare("SELECT key FROM plugin_kv WHERE plugin = ?1 ORDER BY key LIMIT 10000")
            .map_err(err)?;
        let v = st
            .query_map([&self.plugin], |r| r.get(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        Ok(v)
    }
}
