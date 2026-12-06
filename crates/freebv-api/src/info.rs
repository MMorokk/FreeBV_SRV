//! `GET /api/v1/info`: what a server tells anyone who asks.

use serde::{Deserialize, Serialize};

use crate::settings::{AllowedContent, CommunityLink, JoinMode, JoinQuestion};

/// Public description of a server. Readable without signing in, so it holds
/// nothing private.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub description: String,
    /// `freebv-srv` version.
    pub version: String,
    pub api_version: u32,
    pub join_mode: JoinMode,
    pub anonymous_read: bool,
    /// People without an account may send things for review
    /// (`POST /auth/guest`).
    #[serde(default)]
    pub guest_submissions: bool,
    pub allowed_content: AllowedContent,
    pub rules: String,
    pub community_links: Vec<CommunityLink>,
    /// The server has no admin yet and is waiting for its setup token.
    pub needs_setup: bool,
    /// What people answer when asking to join. Only filled in on servers
    /// that are public with approval.
    #[serde(default)]
    pub join_questions: Vec<JoinQuestion>,
    /// Optional features this server supports, such as `"s3"`. Lets newer
    /// apps and future plugins detect what they can use.
    #[serde(default)]
    pub features: Vec<String>,
    /// Plugins this server offers or requires. Always empty until the plugin
    /// system lands; present now so older apps already accept the field.
    #[serde(default)]
    pub plugins: Vec<PluginRef>,
    /// Counts shown in the server browser; only public servers give them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<ServerStats>,
}

/// What a public server holds, roughly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStats {
    pub public_devices: u64,
    /// People who own a public device or had a submission published.
    pub contributors: u64,
}

/// A plugin a server names in its info. Installing one always goes through
/// FreeBV's normal consent screen; a server can never install or grant
/// permissions by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRef {
    pub id: String,
    pub version: String,
    /// BLAKE3 of the plugin package.
    pub hash: String,
    #[serde(default)]
    pub required: bool,
}
