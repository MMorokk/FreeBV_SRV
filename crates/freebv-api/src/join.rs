//! Joining a server: invites, sign-up and join requests.
//!
//! Which of these work depends on the server's [`JoinMode`]:
//!
//! | Mode | Without an invite | With an invite |
//! | --- | --- | --- |
//! | private | refused | account |
//! | public, invite only | refused | account |
//! | public with approval | join request, reviewed | account |
//! | public, open | account | account |
//!
//! An invite made by someone without review rights can be set (by admins)
//! to produce a join request instead of an account.
//!
//! [`JoinMode`]: crate::settings::JoinMode

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// `POST /api/v1/invites`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateInvite {
    /// Role for accounts made with it. Needs `users.invite_unlimited`;
    /// otherwise the server's default role is used.
    #[serde(default)]
    pub role: Option<String>,
    /// How many accounts it can make, 1 to 100. Default 1.
    #[serde(default)]
    pub uses: Option<u32>,
    /// Lifetime in seconds, 1 hour to 90 days. Default 7 days.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Shown to the inviter in their invite list.
    #[serde(default)]
    pub note: String,
}

/// An invite as its creator and admins see it. The secret token is only
/// returned once, by [`InviteCreated`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub id: String,
    pub created_by: String,
    pub role: String,
    pub uses_left: u32,
    pub expires: i64,
    pub created: i64,
    pub needs_approval: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCreated {
    pub invite: Invite,
    /// Give this to the person invited; FreeBV turns it into a
    /// `freebv://` link with the server address.
    pub token: String,
}

/// `POST /api/v1/auth/signup`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignupRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub invite: Option<String>,
    /// Answers to the server's join questions, by question id.
    #[serde(default)]
    pub answers: BTreeMap<String, String>,
    /// Free text for the reviewers.
    #[serde(default)]
    pub note: String,
}

/// What a sign-up produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum SignupResult {
    /// The account exists and is signed in.
    Account(crate::auth::Session),
    /// A reviewer must approve first. Keep `check_token` to ask
    /// `POST /api/v1/join-requests/status` how it went.
    Pending { check_token: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinState {
    Pending,
    Approved,
    Declined,
}

/// `POST /api/v1/join-requests/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinStatusRequest {
    pub check_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinStatus {
    pub state: JoinState,
    /// The reviewer's message, if any.
    pub message: String,
}

/// A join request as reviewers see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub id: String,
    pub username: String,
    pub answers: BTreeMap<String, String>,
    pub note: String,
    /// Set when the request came from a user's invite.
    pub invited_by: Option<String>,
    pub state: JoinState,
    pub created: i64,
}

/// `POST /api/v1/admin/join-requests/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewJoin {
    pub approve: bool,
    #[serde(default)]
    pub message: String,
}
