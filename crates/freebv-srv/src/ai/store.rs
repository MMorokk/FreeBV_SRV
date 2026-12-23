//! Database side of server AI: settings, the key, usage, the credit
//! ledger and rewards.
//!
//! `ai_turns` has one row per model call (tokens, cost, credits, how many
//! of them came from the monthly allowance). `ai_ledger` is append-only:
//! every change to someone's bonus credits is a row, and the bonus is
//! their sum. Rows are never updated or deleted; a reward taken back is a
//! new row with the opposite amount.

use freebv_api::ai::{AiSettings, AiUserUsage, LedgerEntry, LedgerKind};
use freebv_api::submission::SubmitRequest;
use rusqlite::{params, Connection, OptionalExtension};

use crate::db::{self, now, DbError};

const SETTINGS_KEY: &str = "ai_settings";
const KEY_KEY: &str = "ai_key";

pub fn settings(c: &Connection) -> Result<AiSettings, DbError> {
    match db::meta(c, SETTINGS_KEY)? {
        Some(s) => serde_json::from_str(&s).map_err(|e| DbError::Corrupt(e.to_string())),
        None => Ok(AiSettings::default()),
    }
}

pub fn set_settings(c: &Connection, s: &AiSettings) -> Result<(), DbError> {
    let j = serde_json::to_string(s).map_err(|e| DbError::Corrupt(e.to_string()))?;
    db::set_meta(c, SETTINGS_KEY, Some(&j))
}

/// The server's Anthropic API key. Kept in the database like session
/// secrets; never sent to clients or written to logs.
pub fn key(c: &Connection) -> Result<Option<String>, DbError> {
    db::meta(c, KEY_KEY)
}

pub fn set_key(c: &Connection, key: Option<&str>) -> Result<(), DbError> {
    db::set_meta(c, KEY_KEY, key)
}

/// Start of the calendar month (UTC) that `t` is in, in Unix seconds.
pub fn month_start(t: i64) -> i64 {
    let days = t.div_euclid(86_400);
    let (y, m) = year_month(days);
    days_from_civil(y, m, 1) * 86_400
}

// Howard Hinnant's civil calendar algorithms.
fn year_month(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Per-member AI state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Member {
    pub blocked: bool,
    pub block_reason: String,
    /// When they confirmed they are 18 or older.
    pub adult_at: Option<i64>,
}

pub fn member(c: &Connection, user: &str) -> Result<Member, DbError> {
    Ok(c.query_row(
        "SELECT blocked, block_reason, adult_at FROM ai_users WHERE user_id = ?1",
        [user],
        |r| {
            Ok(Member {
                blocked: r.get::<_, i64>(0)? != 0,
                block_reason: r.get(1)?,
                adult_at: r.get(2)?,
            })
        },
    )
    .optional()?
    .unwrap_or_default())
}

pub fn set_blocked(
    c: &Connection,
    user: &str,
    blocked: bool,
    reason: &str,
    by: &str,
) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO ai_users (user_id, blocked, block_reason, blocked_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(user_id) DO UPDATE SET blocked = ?2, block_reason = ?3, blocked_by = ?4",
        params![user, blocked as i64, reason, by],
    )?;
    Ok(())
}

pub fn confirm_adult(c: &Connection, user: &str) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO ai_users (user_id, adult_at) VALUES (?1, ?2)
         ON CONFLICT(user_id) DO UPDATE SET adult_at = COALESCE(adult_at, ?2)",
        params![user, now()],
    )?;
    Ok(())
}

/// What a member has to spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Balance {
    pub allowance_left: u64,
    pub bonus: i64,
    /// Credits spent in the last 24 hours.
    pub last_day: u64,
}

impl Balance {
    /// Credits available now (a negative bonus eats into the allowance).
    pub fn available(&self) -> i64 {
        self.allowance_left as i64 + self.bonus
    }
}

pub fn balance(c: &Connection, user: &str, s: &AiSettings, t: i64) -> Result<Balance, DbError> {
    let used: i64 = c.query_row(
        "SELECT COALESCE(SUM(from_allowance), 0) FROM ai_turns WHERE user_id = ?1 AND at >= ?2",
        params![user, month_start(t)],
        |r| r.get(0),
    )?;
    let last_day: i64 = c.query_row(
        "SELECT COALESCE(SUM(credits), 0) FROM ai_turns WHERE user_id = ?1 AND at > ?2",
        params![user, t - 86_400],
        |r| r.get(0),
    )?;
    Ok(Balance {
        allowance_left: s.monthly_allowance.saturating_sub(used.max(0) as u64),
        bonus: bonus(c, user)?,
        last_day: last_day.max(0) as u64,
    })
}

pub fn bonus(c: &Connection, user: &str) -> Result<i64, DbError> {
    Ok(c.query_row(
        "SELECT COALESCE(SUM(amount), 0) FROM ai_ledger WHERE user_id = ?1",
        [user],
        |r| r.get(0),
    )?)
}

/// Spent by everyone since the start of this month, micro-dollars.
pub fn spent_this_month(c: &Connection, t: i64) -> Result<u64, DbError> {
    let n: i64 = c.query_row(
        "SELECT COALESCE(SUM(cost_micros), 0) FROM ai_turns WHERE at >= ?1",
        [month_start(t)],
        |r| r.get(0),
    )?;
    Ok(n.max(0) as u64)
}

/// One finished model call.
#[derive(Debug, Clone, Default)]
pub struct Turn<'a> {
    pub user: &'a str,
    pub model: &'a str,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
    pub credits: u64,
    /// Request and reply JSON, when the server keeps conversations.
    pub text: Option<String>,
}

/// Records a turn and charges it: the allowance first, then bonus
/// credits. Run inside a transaction. Returns the balance after.
pub fn charge(c: &Connection, t: &Turn<'_>, s: &AiSettings) -> Result<Balance, DbError> {
    let at = now();
    let before = balance(c, t.user, s, at)?;
    let from_allowance = t.credits.min(before.allowance_left);
    let from_bonus = t.credits - from_allowance;
    c.execute(
        "INSERT INTO ai_turns (user_id, at, model, input, output, cache_read, cache_write,
             cost_micros, credits, from_allowance, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            t.user,
            at,
            t.model,
            t.input as i64,
            t.output as i64,
            t.cache_read as i64,
            t.cache_write as i64,
            t.cost_micros as i64,
            t.credits as i64,
            from_allowance as i64,
            t.text
        ],
    )?;
    if from_bonus > 0 {
        let turn = c.last_insert_rowid();
        add(
            c,
            t.user,
            -(from_bonus as i64),
            LedgerKind::Spend,
            &format!("turn:{turn}"),
            "",
            None,
        )?;
    }
    balance(c, t.user, s, at)
}

fn kind_str(k: LedgerKind) -> &'static str {
    match k {
        LedgerKind::Reward => "reward",
        LedgerKind::RewardReversed => "reward_reversed",
        LedgerKind::Adjust => "adjust",
        LedgerKind::Spend => "spend",
        LedgerKind::Other => "other",
    }
}

fn parse_kind(s: &str) -> LedgerKind {
    match s {
        "reward" => LedgerKind::Reward,
        "reward_reversed" => LedgerKind::RewardReversed,
        "adjust" => LedgerKind::Adjust,
        "spend" => LedgerKind::Spend,
        _ => LedgerKind::Other,
    }
}

/// Appends a ledger row.
pub fn add(
    c: &Connection,
    user: &str,
    amount: i64,
    kind: LedgerKind,
    reference: &str,
    reason: &str,
    actor: Option<&str>,
) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO ai_ledger (user_id, at, amount, kind, reference, reason, actor)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user,
            now(),
            amount,
            kind_str(kind),
            reference,
            reason,
            actor
        ],
    )?;
    Ok(())
}

/// The newest ledger rows of a member.
pub fn ledger(c: &Connection, user: &str, limit: u32) -> Result<Vec<LedgerEntry>, DbError> {
    let mut st = c.prepare(
        "SELECT l.at, l.amount, l.kind, l.reference, l.reason, COALESCE(u.username, '')
         FROM ai_ledger l LEFT JOIN users u ON u.id = l.actor
         WHERE l.user_id = ?1 ORDER BY l.id DESC LIMIT ?2",
    )?;
    let v = st
        .query_map(params![user, limit], |r| {
            Ok(LedgerEntry {
                at: r.get(0)?,
                amount: r.get(1)?,
                kind: parse_kind(&r.get::<_, String>(2)?),
                reference: r.get(3)?,
                reason: r.get(4)?,
                by: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

/// Credits a submission earns under `s`, before the monthly cap.
pub fn reward_for(req: &SubmitRequest, s: &AiSettings) -> u64 {
    let board = if req.device.files.is_empty() {
        0
    } else {
        s.reward_board
    };
    let count = |k: &str| {
        req.records
            .iter()
            .filter(|i| i.record.kind() == k && !i.record.is_deleted())
            .count() as u64
    };
    board
        .saturating_add(count("note").saturating_mul(s.reward_note))
        .saturating_add(count("set").saturating_mul(s.reward_reading_set))
}

/// What plugins said a submission earns (`ai.reward`), in place of
/// [`reward_for`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub credits: u64,
    /// The plugins' reasons, each on one line.
    pub why: Vec<String>,
}

/// Grants the reward for an approved submission, within the monthly cap.
/// Does nothing while AI is off. Run inside the approval's transaction.
pub fn reward(
    c: &Connection,
    user: &str,
    submission: &str,
    req: &SubmitRequest,
    name: &str,
    reviewer: &str,
    quote: Option<&Quote>,
) -> Result<u64, DbError> {
    let s = settings(c)?;
    if !s.enabled {
        return Ok(0);
    }
    let got: i64 = c.query_row(
        "SELECT COALESCE(SUM(amount), 0) FROM ai_ledger
         WHERE user_id = ?1 AND kind = 'reward' AND at >= ?2",
        params![user, month_start(now())],
        |r| r.get(0),
    )?;
    let room = s.monthly_reward_cap.saturating_sub(got.max(0) as u64);
    let amount = quote
        .map_or_else(|| reward_for(req, &s), |q| q.credits)
        .min(room);
    if amount > 0 {
        let mut reason = format!("approved: {name}");
        for w in quote.iter().flat_map(|q| &q.why) {
            reason.push_str("; ");
            reason.push_str(w);
        }
        let reason: String = reason.chars().take(200).collect();
        add(
            c,
            user,
            amount as i64,
            LedgerKind::Reward,
            submission,
            &reason,
            Some(reviewer),
        )?;
    }
    Ok(amount)
}

/// Takes back what was granted for the submissions published into a
/// device that is being taken down. Returns the credits taken back.
pub fn reverse_for_device(c: &Connection, device: &str, actor: &str) -> Result<i64, DbError> {
    let mut st = c.prepare(
        "SELECT l.user_id, l.reference, SUM(l.amount) FROM ai_ledger l
         JOIN submissions s ON s.id = l.reference
         WHERE s.published = ?1 AND l.kind IN ('reward', 'reward_reversed')
         GROUP BY l.user_id, l.reference HAVING SUM(l.amount) > 0",
    )?;
    let rows = st
        .query_map([device], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut total = 0;
    for (user, sub, net) in rows {
        add(
            c,
            &user,
            -net,
            LedgerKind::RewardReversed,
            &sub,
            "the published device was taken down",
            Some(actor),
        )?;
        total += net;
    }
    Ok(total)
}

/// Every member who used AI this month, or holds bonus credits, or is
/// blocked; most spent first.
pub fn usage(c: &Connection, t: i64) -> Result<Vec<AiUserUsage>, DbError> {
    let mut st = c.prepare(
        "SELECT u.username,
            (SELECT COUNT(*) FROM ai_turns t WHERE t.user_id = u.id AND t.at >= ?1),
            (SELECT COALESCE(SUM(credits), 0) FROM ai_turns t WHERE t.user_id = u.id AND t.at >= ?1),
            (SELECT COALESCE(SUM(cost_micros), 0) FROM ai_turns t WHERE t.user_id = u.id AND t.at >= ?1),
            (SELECT COALESCE(SUM(amount), 0) FROM ai_ledger l WHERE l.user_id = u.id),
            COALESCE((SELECT blocked FROM ai_users a WHERE a.user_id = u.id), 0)
         FROM users u
         WHERE u.id IN (SELECT user_id FROM ai_turns WHERE at >= ?1)
            OR u.id IN (SELECT user_id FROM ai_ledger)
            OR u.id IN (SELECT user_id FROM ai_users WHERE blocked = 1)
         ORDER BY 3 DESC, u.username LIMIT 1000",
    )?;
    let v = st
        .query_map([month_start(t)], |r| {
            Ok(AiUserUsage {
                username: r.get(0)?,
                turns_this_month: r.get::<_, i64>(1)?.max(0) as u64,
                credits_this_month: r.get::<_, i64>(2)?.max(0) as u64,
                usd_this_month: r.get::<_, i64>(3)? as f64 / 1e6,
                bonus: r.get(4)?,
                blocked: r.get::<_, i64>(5)? != 0,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_starts() {
        // 2026-12-12T23:35:00Z -> 2026-12-01T00:00:00Z
        assert_eq!(month_start(1_797_118_500), 1_796_083_200);
        // 2024-02-29T12:00:00Z -> 2024-02-01
        assert_eq!(month_start(1_709_208_000), 1_706_745_600);
        // The first second of a month is its own start.
        assert_eq!(month_start(1_706_745_600), 1_706_745_600);
        assert_eq!(month_start(0), 0);
    }
}
