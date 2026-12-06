//! Server settings an admin can change from the FreeBV app.
//!
//! Every behaviour of a server is a setting; the values here are only the
//! defaults a new server starts with. Unknown fields from a newer server are
//! ignored and missing ones take their default, so app and server versions
//! can differ.

use serde::{Deserialize, Serialize};

/// 1 GiB.
pub const GIB: u64 = 1 << 30;
/// 1 MiB.
pub const MIB: u64 = 1 << 20;

/// How people get an account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMode {
    /// Hidden; admins create accounts or send invites.
    #[default]
    Private,
    /// Listed; admins (or users, if allowed) invite people.
    PublicInviteOnly,
    /// Listed; people send a join request that is reviewed.
    PublicWithApproval,
    /// Listed; anyone can sign up.
    PublicOpen,
}

impl JoinMode {
    pub fn is_public(self) -> bool {
        self != Self::Private
    }
}

/// Which file licences a server accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedContent {
    #[default]
    Everything,
    OpenLicencesOnly,
}

/// A link shown with the server in the FreeBV server browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityLink {
    /// Shown text, such as "Discord".
    pub label: String,
    /// Must be `https://`; FreeBV opens it in the system browser after
    /// showing the full address.
    pub url: String,
}

impl CommunityLink {
    /// Labels up to 40 characters and `https://` URLs up to 300 bytes with no
    /// spaces or control characters.
    pub fn is_valid(&self) -> bool {
        let label_ok = !self.label.trim().is_empty()
            && self.label.chars().count() <= 40
            && !self.label.chars().any(char::is_control);
        let rest = self.url.strip_prefix("https://").unwrap_or("");
        let url_ok = !rest.is_empty()
            && !rest.starts_with('/')
            && self.url.len() <= 300
            && !self
                .url
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        label_ok && url_ok
    }
}

/// All admin-editable settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Server name shown in FreeBV.
    pub name: String,
    pub description: String,
    pub join_mode: JoinMode,
    /// On public servers, whether people without an account may browse and
    /// download.
    pub anonymous_read: bool,
    /// On public servers, whether people without an account may send
    /// boards, files and notes for review (as a guest).
    pub guest_submissions: bool,
    pub allowed_content: AllowedContent,
    /// Optional rules shown to people joining. Plain text.
    pub rules: String,
    pub community_links: Vec<CommunityLink>,
    /// Users may keep private files at all.
    pub private_files_enabled: bool,
    /// Users may keep private notes and readings at all.
    pub private_notes_enabled: bool,
    /// Default per-user limit for private files, bytes.
    pub private_files_quota: u64,
    /// Default per-user limit for private notes and readings, bytes.
    pub private_notes_quota: u64,
    /// Largest single file accepted, bytes (original size).
    pub max_file_size: u64,
    /// Bonus private space granted per approved submission, bytes.
    pub submission_bonus: u64,
    /// Space each person's staged files (sent for review, not yet decided)
    /// may take, bytes.
    pub submission_space: u64,
    /// Most submissions one person may have waiting at once.
    pub open_submissions_per_user: u32,
    /// Days a rejected submission is kept before it is removed.
    pub rejected_keep_days: u32,
    /// API requests one address may make per minute (blob transfers
    /// included). 0 turns the limit off.
    pub requests_per_minute: u32,
    /// Role given to new accounts.
    pub default_role: String,
    /// Session lifetime without use, seconds.
    pub session_idle_secs: u64,
    /// Questions people answer when asking to join (public with approval).
    pub join_questions: Vec<JoinQuestion>,
    /// Invites a person without the `users.invite_unlimited` permission may
    /// create per 30 days. 0 means no limit.
    pub invites_per_month: u32,
    /// Accounts made from invites created by people without
    /// `moderation.review` wait for review before they can sign in.
    pub user_invites_need_approval: bool,
    /// Admin work (settings, roles, users, audit log) needs two-factor
    /// sign-in, checked again every 12 hours.
    pub admin_two_factor: bool,
}

/// A question shown to people asking to join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinQuestion {
    /// Stable id so answers survive the question being reworded.
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub required: bool,
    /// Empty: free text. Otherwise the answer must be one of these.
    #[serde(default)]
    pub choices: Vec<String>,
}

impl JoinQuestion {
    fn is_valid(&self) -> bool {
        let id_ok = (1..=32).contains(&self.id.len())
            && self
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        let text_ok = !self.text.trim().is_empty() && self.text.chars().count() <= 500;
        let choices_ok = self.choices.len() <= 20
            && self
                .choices
                .iter()
                .all(|c| !c.trim().is_empty() && c.chars().count() <= 100);
        id_ok && text_ok && choices_ok
    }

    /// Checks one answer. `None` means not answered.
    pub fn accepts(&self, answer: Option<&str>) -> bool {
        match answer.map(str::trim).filter(|a| !a.is_empty()) {
            None => !self.required,
            Some(a) if self.choices.is_empty() => a.chars().count() <= 2000,
            Some(a) => self.choices.iter().any(|c| c == a),
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            name: "FreeBV server".to_owned(),
            description: String::new(),
            join_mode: JoinMode::Private,
            anonymous_read: false,
            guest_submissions: false,
            allowed_content: AllowedContent::Everything,
            rules: String::new(),
            community_links: Vec::new(),
            private_files_enabled: true,
            private_notes_enabled: true,
            private_files_quota: 2 * GIB,
            private_notes_quota: 50 * MIB,
            max_file_size: 2 * GIB,
            submission_bonus: 0,
            submission_space: 2 * GIB,
            open_submissions_per_user: 20,
            rejected_keep_days: 30,
            requests_per_minute: 600,
            default_role: crate::perm::roles::READER.to_owned(),
            session_idle_secs: 30 * 24 * 3600,
            join_questions: Vec::new(),
            invites_per_month: 3,
            user_invites_need_approval: true,
            admin_two_factor: true,
        }
    }
}

/// Why a [`Settings`] value was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("setting {field}: {reason}")]
pub struct SettingsError {
    pub field: &'static str,
    pub reason: &'static str,
}

impl Settings {
    /// Checks every field; the server refuses to save anything that fails.
    pub fn validate(&self) -> Result<(), SettingsError> {
        let bad = |field, reason| Err(SettingsError { field, reason });
        if self.name.trim().is_empty() || self.name.chars().count() > 80 {
            return bad("name", "1 to 80 characters");
        }
        if self.description.chars().count() > 2000 {
            return bad("description", "at most 2000 characters");
        }
        if self.rules.chars().count() > 20_000 {
            return bad("rules", "at most 20000 characters");
        }
        if self.community_links.len() > 20 {
            return bad("community_links", "at most 20 links");
        }
        if !self.community_links.iter().all(CommunityLink::is_valid) {
            return bad(
                "community_links",
                "each needs a short label and an https:// address",
            );
        }
        if self.max_file_size == 0 || self.max_file_size > 64 * GIB {
            return bad("max_file_size", "between 1 byte and 64 GiB");
        }
        if self.default_role.is_empty() {
            return bad("default_role", "must name a role");
        }
        if self.join_questions.len() > 20 || !self.join_questions.iter().all(JoinQuestion::is_valid)
        {
            return bad(
                "join_questions",
                "up to 20 questions, each with a short id and text",
            );
        }
        let mut ids: Vec<&str> = self.join_questions.iter().map(|q| q.id.as_str()).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return bad("join_questions", "question ids must be different");
        }
        if self.requests_per_minute != 0 && self.requests_per_minute < 30 {
            return bad("requests_per_minute", "0 (no limit) or at least 30");
        }
        if !(1..=3650).contains(&self.rejected_keep_days) {
            return bad("rejected_keep_days", "between 1 and 3650 days");
        }
        if !(300..=365 * 24 * 3600).contains(&self.session_idle_secs) {
            return bad("session_idle_secs", "between 5 minutes and a year");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_plan() {
        let s = Settings::default();
        assert_eq!(s.join_mode, JoinMode::Private);
        assert_eq!(s.private_files_quota, 2 * GIB);
        assert_eq!(s.private_notes_quota, 50 * MIB);
        s.validate().unwrap();
    }

    #[test]
    fn partial_json_fills_defaults() {
        let s: Settings = serde_json::from_str(r#"{"name":"Shop","future_field":1}"#).unwrap();
        assert_eq!(s.name, "Shop");
        assert_eq!(s.private_files_quota, 2 * GIB);
    }

    #[test]
    fn links_must_be_https() {
        let l = |url: &str| CommunityLink {
            label: "Chat".into(),
            url: url.into(),
        };
        assert!(l("https://discord.gg/abc").is_valid());
        for bad in [
            "http://x",
            "javascript:alert(1)",
            "https://",
            "https:///x",
            "https://a b",
            "file:///etc",
        ] {
            assert!(!l(bad).is_valid(), "{bad}");
        }
    }
}
