//! `GET /api/v1/info`: what a server tells anyone who asks.

use serde::{Deserialize, Serialize};

use crate::settings::{AllowedContent, CommunityLink, JoinMode};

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
    pub allowed_content: AllowedContent,
    pub rules: String,
    pub community_links: Vec<CommunityLink>,
    /// The server has no admin yet and is waiting for its setup token.
    pub needs_setup: bool,
    /// Optional features this server supports, such as `"s3"`. Lets newer
    /// apps and future plugins detect what they can use.
    #[serde(default)]
    pub features: Vec<String>,
}
