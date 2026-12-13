//! Plugins on a server: admin management and what clients see.
//!
//! A server holds signed `.fbvp` packages. Server plugins (`kind = "server"`)
//! run inside FreeBV_SRV on its hooks; app plugins (`viewer`, `format`) are
//! offered to members, or required to join. Either way the server lists
//! them in [`crate::info::ServerInfo::plugins`] so people can see what runs.
//! A server never installs anything in the app or grants permissions: the
//! app shows its own consent screen.

use serde::{Deserialize, Serialize};

/// Largest package an admin can upload.
pub const MAX_PACKAGE: usize = 64 << 20;

/// Kinds a manifest may name.
pub const KINDS: &[&str] = &["viewer", "format", "server"];

/// A plugin as admins see it (`GET /admin/plugins`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `viewer`, `format` or `server`.
    pub kind: String,
    pub publisher: String,
    /// Where its source is (https).
    pub source: String,
    #[serde(default)]
    pub description: String,
    /// SHA-256 of the package, hex.
    pub sha256: String,
    /// The minisign public key that signed it (base64).
    pub key: String,
    /// What its manifest asks for.
    pub requested: Vec<String>,
    /// What the admin granted (server plugins only; app plugins are
    /// granted by each person in the app).
    pub granted: Vec<String>,
    /// Members must install it to use this server (app plugins only).
    pub required: bool,
    pub enabled: bool,
    /// Hooks it runs here (server plugins only).
    #[serde(default)]
    pub hooks: Vec<String>,
    /// Why it is not running, if it isn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Calls that failed since the server started.
    #[serde(default)]
    pub faults: u32,
    pub installed_at: i64,
    pub updated_at: i64,
}

/// `PATCH /admin/plugins/{id}`. Missing fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Server plugins: a subset of what it requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted: Option<Vec<String>>,
}

/// One line of a server plugin's log (`GET /admin/plugins/{id}/log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLogLine {
    pub at: i64,
    /// `debug`, `info`, `warn`, `error`; `fault` for the host's own notes.
    pub level: String,
    pub message: String,
}

/// Query of `POST /admin/plugins` (the body is the `.fbvp` package).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginUpload {
    /// For an app plugin: members must install it.
    #[serde(default)]
    pub required: bool,
    /// For an update signed with a different key than the installed one:
    /// the admin confirmed the new key.
    #[serde(default)]
    pub new_key: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_skips_missing_fields() {
        let u = PluginUpdate {
            enabled: Some(false),
            ..PluginUpdate::default()
        };
        assert_eq!(
            serde_json::to_string(&u).unwrap_or_default(),
            r#"{"enabled":false}"#
        );
        let back: PluginUpdate = serde_json::from_str("{}").unwrap_or_default();
        assert_eq!(back, PluginUpdate::default());
    }
}
