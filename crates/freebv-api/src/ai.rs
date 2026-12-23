//! Server-shared AI help.
//!
//! An admin can let members use FreeBV's AI help on the server's own
//! Anthropic API key. The server is a narrow feature endpoint, not a
//! Claude relay: it adds FreeBV's fixed system prompt and tool list
//! itself, takes only models the admin allows, and the client can't add
//! its own prompt or tools. Tools still run in the app, on the open
//! board; the app sends their results in the next turn.
//!
//! - `GET /api/v1/ai` ([`AiStatus`]): whether AI is on and what the caller
//!   has left.
//! - `POST /api/v1/ai/turn` ([`TurnRequest`] -> [`TurnReply`]): one model
//!   call. Needs `ai.use`.
//! - `POST /api/v1/ai/turn/stream` (the same request): the same call, with
//!   the answer's text as it is written. The reply is one JSON
//!   [`TurnEvent`] per line (`application/x-ndjson`). Servers that have it
//!   say so in [`AiStatus::streaming`].
//! - `POST /api/v1/ai/confirm-age`: the caller says they are 18 or older
//!   (servers with [`AiSettings::adults_only`]).
//! - `GET /api/v1/ai/ledger?user=` ([`LedgerEntry`] list): credit changes;
//!   one's own, or anyone's with `ai.moderate`.
//! - `POST /api/v1/ai/users/{username}` ([`AiUserAction`]): moderators
//!   block or unblock someone from AI or give or take credits.
//! - `GET /api/v1/admin/ai` ([`AiAdmin`]), `PUT /api/v1/admin/ai`
//!   ([`AiSettings`]), `PUT /api/v1/admin/ai/key` ([`SetAiKey`]): admin
//!   settings and the key. Need `ai.admin`.
//!
//! Credits: one credit is [`CREDIT_USD`] of real usage (tokens times the
//! model's list price). Each member gets a monthly allowance, spent
//! first, plus bonus credits from rewards: approving a submission grants
//! them, taking the published device down takes them back. Credits can't
//! be bought; Anthropic's terms forbid reselling the API without its
//! approval.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ApiError;

/// What one credit is worth, in US dollars.
pub const CREDIT_USD: f64 = 0.001;

/// Most messages in one turn's history.
pub const MAX_MESSAGES_LIMIT: u32 = 1000;

/// Most photos an admin may allow in one conversation.
pub const MAX_PHOTOS_LIMIT: u32 = 20;

/// Largest photo in a turn, in bytes of base64.
pub const MAX_PHOTO_BASE64: usize = 5 << 20;

/// Longest reason given for a block or a credit change.
pub const MAX_REASON: usize = 200;

/// Everything an admin sets about server AI. Unknown fields are ignored
/// and missing ones take their default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiSettings {
    /// AI help on or off. Off stops every turn at once (the kill switch).
    pub enabled: bool,
    /// Model ids members may use; the first is the default.
    pub models: Vec<String>,
    /// Credits each member may spend per calendar month (UTC), before
    /// bonus credits.
    pub monthly_allowance: u64,
    /// Credits one member may spend in 24 hours. 0: no daily limit.
    pub daily_limit: u64,
    /// Whole-server spending per calendar month, US dollars. AI stops for
    /// everyone when it is reached.
    pub monthly_budget_usd: u32,
    /// Largest request, in estimated input tokens (about 4 bytes each).
    pub max_input_tokens: u32,
    /// Most messages in one conversation.
    pub max_messages: u32,
    /// Most photos in one conversation. 0: members can't send photos.
    pub max_photos: u32,
    /// Turns one member may start per minute.
    pub turns_per_minute: u32,
    /// Turns one member may have running at once.
    pub concurrent_turns: u32,
    /// Days an account must exist before it may use AI.
    pub min_account_days: u32,
    /// Members must confirm they are 18 or older first.
    pub adults_only: bool,
    /// Keep the text of every turn on the server. Members are told.
    pub store_conversations: bool,
    /// Bonus credits for an approved submission that adds files.
    pub reward_board: u64,
    /// Bonus credits per note in an approved submission.
    pub reward_note: u64,
    /// Bonus credits per reading set in an approved submission.
    pub reward_reading_set: u64,
    /// Most reward credits one member may get per calendar month.
    pub monthly_reward_cap: u64,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            models: vec![
                "claude-sonnet-5-5".to_owned(),
                "claude-haiku-5-5".to_owned(),
                "claude-opus-5-5".to_owned(),
            ],
            monthly_allowance: 1000,
            daily_limit: 300,
            monthly_budget_usd: 20,
            max_input_tokens: 150_000,
            max_messages: 200,
            max_photos: 0,
            turns_per_minute: 10,
            concurrent_turns: 1,
            min_account_days: 0,
            adults_only: true,
            store_conversations: false,
            reward_board: 500,
            reward_note: 200,
            reward_reading_set: 100,
            monthly_reward_cap: 2000,
        }
    }
}

/// Why an [`AiSettings`] value was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("AI setting {field}: {reason}")]
pub struct AiSettingsError {
    pub field: &'static str,
    pub reason: &'static str,
}

impl AiSettings {
    /// Checks every field. `known` says whether a model id is one the
    /// server can use.
    pub fn validate(&self, known: impl Fn(&str) -> bool) -> Result<(), AiSettingsError> {
        let bad = |field, reason| Err(AiSettingsError { field, reason });
        if self.models.is_empty() || self.models.len() > 10 {
            return bad("models", "pick 1 to 10 models");
        }
        if !self.models.iter().all(|m| known(m)) {
            return bad("models", "only models this server knows");
        }
        let mut m = self.models.clone();
        m.sort_unstable();
        m.dedup();
        if m.len() != self.models.len() {
            return bad("models", "each model once");
        }
        if self.monthly_budget_usd == 0 || self.monthly_budget_usd > 1_000_000 {
            return bad("monthly_budget_usd", "between 1 and 1000000 dollars");
        }
        if !(1000..=1_000_000).contains(&self.max_input_tokens) {
            return bad("max_input_tokens", "between 1000 and 1000000");
        }
        if !(2..=MAX_MESSAGES_LIMIT).contains(&self.max_messages) {
            return bad("max_messages", "between 2 and 1000");
        }
        if self.max_photos > MAX_PHOTOS_LIMIT {
            return bad("max_photos", "at most 20");
        }
        if !(1..=600).contains(&self.turns_per_minute) {
            return bad("turns_per_minute", "between 1 and 600");
        }
        if !(1..=10).contains(&self.concurrent_turns) {
            return bad("concurrent_turns", "between 1 and 10");
        }
        if self.min_account_days > 3650 {
            return bad("min_account_days", "at most 3650 days");
        }
        let big = 100_000_000;
        if [
            self.monthly_allowance,
            self.daily_limit,
            self.reward_board,
            self.reward_note,
            self.reward_reading_set,
            self.monthly_reward_cap,
        ]
        .iter()
        .any(|v| *v > big)
        {
            return bad("credits", "at most 100000000 credits");
        }
        Ok(())
    }
}

/// `GET /admin/ai`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiAdmin {
    pub settings: AiSettings,
    /// The key, masked (`sk-ant-…abcd`), or `None` when none is set. The
    /// key itself never leaves the server.
    pub key: Option<String>,
    /// Every model the server can use, for the picker.
    pub known_models: Vec<AiModel>,
    /// Spent by everyone this calendar month, US dollars.
    pub spent_this_month_usd: f64,
    /// Members' use this month, most first.
    pub usage: Vec<AiUserUsage>,
}

/// A model the server knows, with its list price.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiModel {
    pub id: String,
    pub label: String,
    /// What it is good for, one line.
    pub purpose: String,
    /// US dollars per million input and output tokens.
    pub input_usd_per_mtok: f64,
    pub output_usd_per_mtok: f64,
}

/// One member's AI use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiUserUsage {
    pub username: String,
    pub turns_this_month: u64,
    pub credits_this_month: u64,
    pub usd_this_month: f64,
    /// Bonus credits (rewards and changes, less what was spent of them).
    /// Can be below zero after a reward is taken back.
    pub bonus: i64,
    pub blocked: bool,
}

/// `PUT /admin/ai/key`. Needs a fresh code from the authenticator app
/// when the admin has two-factor sign-in on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAiKey {
    /// The Anthropic API key; `None` removes it.
    pub key: Option<String>,
    #[serde(default)]
    pub code: String,
}

/// `GET /ai`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AiStatus {
    /// The admin turned AI on and set a key.
    pub enabled: bool,
    /// The caller may use it now. When not, `reason` says why.
    pub available: bool,
    pub reason: Option<String>,
    /// Models the caller may pick; the first is the default.
    pub models: Vec<AiModel>,
    /// Left of this month's allowance.
    pub allowance_left: u64,
    pub monthly_allowance: u64,
    /// Bonus credits; below zero after a reward was taken back.
    pub bonus: i64,
    /// The caller must confirm they are 18 or older first.
    pub needs_age_confirmation: bool,
    /// The server keeps the text of turns.
    pub stores_conversations: bool,
    /// Rewards for approved submissions, for the app to show.
    pub reward_board: u64,
    pub reward_note: u64,
    pub reward_reading_set: u64,
    /// The server has `POST /ai/turn/stream`.
    #[serde(default)]
    pub streaming: bool,
    /// Most photos in one conversation; 0 when photos are not taken.
    #[serde(default)]
    pub max_photos: u32,
    /// Names of server plugins that read what members ask, to check it
    /// before it goes to the AI. Apps show them to the member.
    #[serde(default)]
    pub read_by_plugins: Vec<String>,
}

/// `POST /ai/turn`: the conversation so far, in Messages API form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnRequest {
    /// Model id; empty for the server's default.
    #[serde(default)]
    pub model: String,
    /// `messages`, oldest first; the last is the user's. Content blocks may
    /// be `text`, `tool_result` and, up to [`AiStatus::max_photos`],
    /// `image` with base64 JPEG or PNG data (user), and `text`, `thinking`,
    /// `redacted_thinking`, `tool_use`, `fallback` (assistant, as returned).
    pub messages: Vec<Value>,
    /// Names of FreeBV tools this app can run. Names the server does not
    /// offer are ignored.
    #[serde(default)]
    pub tools: Vec<String>,
}

/// Tokens used by one turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

/// The model's answer and what it cost.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnReply {
    /// Content blocks, exactly as the API returned them.
    pub content: Vec<Value>,
    pub stop_reason: String,
    #[serde(default)]
    pub refusal_category: Option<String>,
    /// The model that answered.
    pub model: String,
    pub usage: TurnUsage,
    /// Credits this turn cost.
    pub credits: u64,
    /// What the caller has left afterwards.
    pub allowance_left: u64,
    pub bonus: i64,
}

/// One line of a `POST /ai/turn/stream` reply. The last line is `done` or
/// `error`; a reply that ends without either was cut off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TurnEvent {
    /// More of the answer's text, to show at once.
    Text { text: String },
    /// The whole answer; it replaces the text shown so far.
    Done(Box<TurnReply>),
    /// The turn failed; the text shown so far is all there is.
    Error(ApiError),
    /// Nothing new; the connection is alive.
    Ping,
    /// From a newer server; skip it.
    #[serde(other)]
    Other,
}

/// Why credits changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerKind {
    /// Granted for an approved submission.
    Reward,
    /// A reward taken back because its content was taken down.
    RewardReversed,
    /// A moderator gave or took credits.
    Adjust,
    /// Bonus credits spent on a turn (after the allowance ran out).
    Spend,
    #[serde(other)]
    Other,
}

/// One change to someone's bonus credits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub at: i64,
    pub amount: i64,
    pub kind: LedgerKind,
    /// The submission rewarded, or empty.
    pub reference: String,
    pub reason: String,
    /// Who made the change; empty for the server itself.
    pub by: String,
}

/// `POST /ai/users/{username}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AiUserAction {
    Block {
        reason: String,
    },
    Unblock,
    /// Gives (or, below zero, takes) bonus credits.
    Credits {
        amount: i64,
        reason: String,
    },
}

/// Checks a short reason: 1 to [`MAX_REASON`] characters, no control
/// characters.
pub fn reason_ok(r: &str) -> bool {
    let t = r.trim();
    !t.is_empty() && t.chars().count() <= MAX_REASON && !t.chars().any(char::is_control)
}

/// Credits for a dollar amount, rounded up.
pub fn credits_for(usd: f64) -> u64 {
    if usd <= 0.0 {
        return 0;
    }
    (usd / CREDIT_USD - 1e-9).ceil().max(0.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_off() {
        let s = AiSettings::default();
        assert!(!s.enabled);
        assert!(s.adults_only);
        assert!(!s.store_conversations);
        s.validate(|_| true).unwrap();
        assert!(s.validate(|m| m != "claude-opus-5-5").is_err());
        let partial: AiSettings = serde_json::from_str(r#"{"enabled":true,"x":1}"#).unwrap();
        assert!(partial.enabled);
        assert_eq!(partial.reward_board, 500);
    }

    #[test]
    fn bad_settings_are_named() {
        let mut s = AiSettings::default();
        s.models.push("claude-sonnet-5-5".into());
        assert_eq!(s.validate(|_| true).unwrap_err().field, "models");
        let s = AiSettings {
            monthly_budget_usd: 0,
            ..Default::default()
        };
        assert_eq!(
            s.validate(|_| true).unwrap_err().field,
            "monthly_budget_usd"
        );
        let s = AiSettings {
            concurrent_turns: 0,
            ..Default::default()
        };
        assert!(s.validate(|_| true).is_err());
    }

    #[test]
    fn events_on_the_wire() {
        let e = TurnEvent::Error(ApiError::new(crate::ErrorCode::RateLimited, "busy"));
        let j = serde_json::to_string(&e).unwrap();
        assert_eq!(
            j,
            r#"{"type":"error","code":"rate_limited","message":"busy"}"#
        );
        assert_eq!(serde_json::from_str::<TurnEvent>(&j).unwrap(), e);
        let later = r#"{"type":"from_the_future","x":1}"#;
        assert_eq!(
            serde_json::from_str::<TurnEvent>(later).unwrap(),
            TurnEvent::Other
        );
    }

    #[test]
    fn credits_round_up() {
        assert_eq!(credits_for(0.0), 0);
        assert_eq!(credits_for(0.001), 1);
        assert_eq!(credits_for(0.0011), 2);
        assert_eq!(credits_for(1.0), 1000);
        assert_eq!(credits_for(-1.0), 0);
    }

    #[test]
    fn actions_and_kinds_on_the_wire() {
        let a: AiUserAction =
            serde_json::from_str(r#"{"action":"credits","amount":-5,"reason":"x"}"#).unwrap();
        assert_eq!(
            a,
            AiUserAction::Credits {
                amount: -5,
                reason: "x".into()
            }
        );
        let k: LedgerKind = serde_json::from_str(r#""future""#).unwrap();
        assert_eq!(k, LedgerKind::Other);
        assert!(reason_ok("spam"));
        assert!(!reason_ok(" "));
        assert!(!reason_ok("a\nb"));
    }
}
