//! Database side of submissions and public device records.

use freebv_api::submission::{Contributor, SubmissionState, SubmitRequest};
use freebv_api::BlobHash;
use rusqlite::{params, Connection, OptionalExtension};

use crate::db::{now, DbError};

/// A stored submission.
#[derive(Debug, Clone)]
pub struct SubRow {
    pub id: String,
    pub submitter_id: Option<String>,
    pub submitter: String,
    pub target: Option<String>,
    pub state: SubmissionState,
    pub req: SubmitRequest,
    pub name: String,
    pub files: u32,
    pub records: u32,
    pub size: u64,
    pub review_message: String,
    pub reviewer: String,
    pub published: Option<String>,
    pub created: i64,
    pub updated: i64,
}

const COLS: &str = "s.id, s.submitter, COALESCE(u.username, ''), s.target, s.state, s.json, \
    s.name, s.files, s.records, s.size, s.review_message, COALESCE(r.username, ''), \
    s.published, s.created, s.updated \
    FROM submissions s LEFT JOIN users u ON u.id = s.submitter \
    LEFT JOIN users r ON r.id = s.reviewer";

type Raw = (
    String,
    Option<String>,
    String,
    Option<String>,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    String,
    String,
    Option<String>,
    i64,
    i64,
);

fn raw(r: &rusqlite::Row<'_>) -> rusqlite::Result<Raw> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
    ))
}

fn parse(r: Raw) -> Result<SubRow, DbError> {
    let corrupt = |e: String| DbError::Corrupt(e);
    Ok(SubRow {
        id: r.0,
        submitter_id: r.1,
        submitter: r.2,
        target: r.3,
        state: SubmissionState::parse(&r.4).ok_or_else(|| corrupt(format!("state {:?}", r.4)))?,
        req: serde_json::from_str(&r.5).map_err(|e| corrupt(e.to_string()))?,
        name: r.6,
        files: r.7 as u32,
        records: r.8 as u32,
        size: r.9 as u64,
        review_message: r.10,
        reviewer: r.11,
        published: r.12,
        created: r.13,
        updated: r.14,
    })
}

pub fn get(c: &Connection, id: &str) -> Result<Option<SubRow>, DbError> {
    c.query_row(&format!("SELECT {COLS} WHERE s.id = ?1"), [id], raw)
        .optional()?
        .map(parse)
        .transpose()
}

/// What a submission's content row holds besides its JSON.
pub struct Content<'a> {
    pub req: &'a SubmitRequest,
    pub name: &'a str,
    pub size: u64,
    /// Every file and photo it names.
    pub hashes: &'a [BlobHash],
}

fn json(req: &SubmitRequest) -> Result<String, DbError> {
    serde_json::to_string(req).map_err(|e| DbError::Corrupt(e.to_string()))
}

fn put_files(c: &Connection, id: &str, hashes: &[BlobHash]) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM submission_files WHERE submission_id = ?1",
        [id],
    )?;
    for h in hashes {
        c.execute(
            "INSERT OR IGNORE INTO submission_files (submission_id, hash) VALUES (?1, ?2)",
            params![id, h.as_bytes().as_slice()],
        )?;
    }
    Ok(())
}

pub fn insert(c: &Connection, id: &str, submitter: &str, x: &Content<'_>) -> Result<(), DbError> {
    let t = now();
    c.execute(
        "INSERT INTO submissions (id, submitter, target, state, json, name, files, records,
             size, created, updated)
         VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![
            id,
            submitter,
            x.req.target.map(|t| t.to_string()),
            json(x.req)?,
            x.name,
            x.req.device.files.len() as i64,
            x.req.records.len() as i64,
            x.size as i64,
            t
        ],
    )?;
    put_files(c, id, x.hashes)
}

/// Replaces the content of an open submission and puts it back in the queue.
pub fn replace(c: &Connection, id: &str, x: &Content<'_>) -> Result<(), DbError> {
    c.execute(
        "UPDATE submissions SET target = ?2, state = 'pending', json = ?3, name = ?4,
             files = ?5, records = ?6, size = ?7, updated = MAX(?8, updated + 1)
         WHERE id = ?1",
        params![
            id,
            x.req.target.map(|t| t.to_string()),
            json(x.req)?,
            x.name,
            x.req.device.files.len() as i64,
            x.req.records.len() as i64,
            x.size as i64,
            now()
        ],
    )?;
    put_files(c, id, x.hashes)
}

/// Records a review decision.
pub fn decide(
    c: &Connection,
    id: &str,
    state: SubmissionState,
    reviewer: &str,
    message: &str,
    published: Option<&str>,
) -> Result<(), DbError> {
    c.execute(
        "UPDATE submissions SET state = ?2, reviewer = ?3, review_message = ?4,
             published = ?5, updated = ?6
         WHERE id = ?1",
        params![id, state.as_str(), reviewer, message, published, now()],
    )?;
    Ok(())
}

pub fn delete(c: &Connection, id: &str) -> Result<(), DbError> {
    c.execute("DELETE FROM submissions WHERE id = ?1", [id])?;
    Ok(())
}

/// Submissions newest change first. `submitter` limits to one person's.
pub fn list(
    c: &Connection,
    submitter: Option<&str>,
    state: Option<SubmissionState>,
    after: Option<(i64, String)>,
    limit: u32,
) -> Result<Vec<SubRow>, DbError> {
    let (at, aid) = after.unwrap_or((i64::MAX, String::new()));
    let mut st = c.prepare(&format!(
        "SELECT {COLS}
         WHERE (?1 IS NULL OR s.submitter = ?1) AND (?2 IS NULL OR s.state = ?2)
           AND (s.updated < ?3 OR (s.updated = ?3 AND ?4 != '' AND s.id < ?4))
         ORDER BY s.updated DESC, s.id DESC LIMIT ?5"
    ))?;
    let rows = st
        .query_map(
            params![
                submitter,
                state.map(SubmissionState::as_str),
                at,
                aid,
                limit as i64
            ],
            raw,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter().map(parse).collect()
}

pub fn pending_count(c: &Connection) -> Result<u32, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM submissions WHERE state = 'pending'",
        [],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

/// Pending or sent back, by one person.
pub fn open_count(c: &Connection, user: &str) -> Result<u32, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM submissions
         WHERE submitter = ?1 AND state IN ('pending', 'changes_requested')",
        [user],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

/// Whether a submission names a file or photo.
pub fn names_blob(c: &Connection, id: &str, hash: &BlobHash) -> Result<bool, DbError> {
    Ok(c.query_row(
        "SELECT 1 FROM submission_files WHERE submission_id = ?1 AND hash = ?2",
        params![id, hash.as_bytes().as_slice()],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// The sandboxed parser's state for a file, if it was queued.
pub fn check(c: &Connection, hash: &BlobHash) -> Result<Option<(String, String)>, DbError> {
    Ok(c.query_row(
        "SELECT state, COALESCE(error, '') FROM extracts WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

// ---- staged files -------------------------------------------------------

/// Gives `user` a staged reference to a blob, unless they already have one
/// of any kind; that one counts as new again.
pub fn add_staged_ref(c: &Connection, hash: &BlobHash, user: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO blob_refs (hash, user_id, private, created, staged)
         VALUES (?1, ?2, 0, ?3, 1)
         ON CONFLICT(hash, user_id) DO UPDATE SET created = excluded.created",
        params![hash.as_bytes().as_slice(), user, now()],
    )?;
    Ok(())
}

/// Bytes of staged files a user holds.
pub fn staged_used(c: &Connection, user: &str) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(b.size), 0) FROM blob_refs r JOIN blobs b ON b.hash = r.hash
         WHERE r.user_id = ?1 AND r.staged = 1",
        [user],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// Bytes of staged files all guests hold together.
pub fn staged_used_by_guests(c: &Connection) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(b.size), 0) FROM blob_refs r JOIN blobs b ON b.hash = r.hash
         JOIN users u ON u.id = r.user_id
         WHERE r.staged = 1 AND u.role = ?1",
        [freebv_api::perm::roles::GUEST],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// The files and photos a submission names.
pub fn files_of(c: &Connection, id: &str) -> Result<Vec<Vec<u8>>, DbError> {
    let mut st = c.prepare("SELECT hash FROM submission_files WHERE submission_id = ?1")?;
    let v = st
        .query_map([id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

/// Drops a user's staged references to `files` (see [`files_of`]) that no
/// open submission of theirs names any more. Their other staged files stay:
/// those may be on their way into a submission not sent yet.
pub fn drop_unused_staged(c: &Connection, user: &str, files: &[Vec<u8>]) -> Result<(), DbError> {
    for h in files {
        c.execute(
            "DELETE FROM blob_refs WHERE user_id = ?1 AND hash = ?2 AND staged = 1
               AND NOT EXISTS (
                 SELECT 1 FROM submission_files f
                 JOIN submissions s ON s.id = f.submission_id
                 WHERE f.hash = ?2 AND s.submitter = ?1
                   AND s.state IN ('pending', 'changes_requested'))",
            params![user, h],
        )?;
    }
    Ok(())
}

// ---- public records and credits ------------------------------------------

/// The stored copy of a public record: kind and body.
pub fn record(c: &Connection, device: &str, id: &str) -> Result<Option<(String, String)>, DbError> {
    Ok(c.query_row(
        "SELECT kind, body FROM device_records WHERE device_id = ?1 AND id = ?2",
        [device, id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

pub struct PutRecord<'a> {
    pub id: &'a str,
    pub board: &'a BlobHash,
    pub kind: &'a str,
    pub body: &'a str,
    pub updated_ms: u64,
    pub photos: &'a [BlobHash],
}

pub fn put_record(
    c: &Connection,
    device: &str,
    author: Option<&str>,
    r: &PutRecord<'_>,
) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO device_records (device_id, id, board, kind, body, author, updated_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(device_id, id) DO UPDATE SET board = ?3, kind = ?4, body = ?5,
             author = ?6, updated_ms = ?7",
        params![
            device,
            r.id,
            r.board.as_bytes().as_slice(),
            r.kind,
            r.body,
            author,
            r.updated_ms as i64
        ],
    )?;
    c.execute(
        "DELETE FROM device_record_photos WHERE device_id = ?1 AND record_id = ?2",
        [device, r.id],
    )?;
    for h in r.photos {
        c.execute(
            "INSERT OR IGNORE INTO device_record_photos (device_id, record_id, hash)
             VALUES (?1, ?2, ?3)",
            params![device, r.id, h.as_bytes().as_slice()],
        )?;
    }
    Ok(())
}

/// Public records of a device: board, kind, body, author name.
pub fn records(
    c: &Connection,
    device: &str,
) -> Result<Vec<(BlobHash, String, String, String)>, DbError> {
    let mut st = c.prepare(
        "SELECT r.board, r.kind, r.body, COALESCE(u.username, '')
         FROM device_records r LEFT JOIN users u ON u.id = r.author
         WHERE r.device_id = ?1 ORDER BY r.updated_ms, r.id",
    )?;
    let rows = st
        .query_map([device], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(b, k, body, a)| {
            let b: [u8; 32] = b
                .try_into()
                .map_err(|_| DbError::Corrupt("board hash".into()))?;
            Ok((BlobHash::from_bytes(b), k, body, a))
        })
        .collect()
}

/// One public note: its board file, body and author's name.
pub fn note(
    c: &Connection,
    device: &str,
    id: &str,
) -> Result<Option<(BlobHash, String, String)>, DbError> {
    let row: Option<(Vec<u8>, String, String)> = c
        .query_row(
            "SELECT r.board, r.body, COALESCE(u.username, '')
             FROM device_records r LEFT JOIN users u ON u.id = r.author
             WHERE r.device_id = ?1 AND r.id = ?2 AND r.kind = 'note'",
            [device, id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(b, body, author)| {
        let b: [u8; 32] = b
            .try_into()
            .map_err(|_| DbError::Corrupt("board hash".into()))?;
        Ok((BlobHash::from_bytes(b), body, author))
    })
    .transpose()
}

pub fn record_count(c: &Connection, device: &str) -> Result<u32, DbError> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM device_records WHERE device_id = ?1",
        [device],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

pub fn delete_record(c: &Connection, device: &str, id: &str) -> Result<bool, DbError> {
    c.execute(
        "DELETE FROM device_record_photos WHERE device_id = ?1 AND record_id = ?2",
        [device, id],
    )?;
    Ok(c.execute(
        "DELETE FROM device_records WHERE device_id = ?1 AND id = ?2",
        [device, id],
    )? > 0)
}

pub fn credit(c: &Connection, device: &str, user: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO device_credits (device_id, user_id, submissions) VALUES (?1, ?2, 1)
         ON CONFLICT(device_id, user_id) DO UPDATE SET submissions = submissions + 1",
        [device, user],
    )?;
    Ok(())
}

pub fn contributors(c: &Connection, device: &str) -> Result<Vec<Contributor>, DbError> {
    let mut st = c.prepare(
        "SELECT u.username, k.submissions FROM device_credits k
         JOIN users u ON u.id = k.user_id
         WHERE k.device_id = ?1 ORDER BY k.submissions DESC, u.username LIMIT 50",
    )?;
    let v = st
        .query_map([device], |r| {
            Ok(Contributor {
                username: r.get(0)?,
                submissions: r.get::<_, i64>(1)? as u32,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

pub fn add_bonus(c: &Connection, user: &str, bytes: u64) -> Result<(), DbError> {
    if bytes > 0 {
        c.execute(
            "UPDATE users SET bonus_bytes = MIN(bonus_bytes + ?2, 9223372036854775807)
             WHERE id = ?1",
            params![user, bytes.min(i64::MAX as u64) as i64],
        )?;
    }
    Ok(())
}

/// Removes rejected submissions last changed before `before`; returns how
/// many went.
pub fn purge_rejected(c: &Connection, before: i64) -> Result<usize, DbError> {
    Ok(c.execute(
        "DELETE FROM submissions WHERE state = 'rejected' AND updated < ?1",
        [before],
    )?)
}
