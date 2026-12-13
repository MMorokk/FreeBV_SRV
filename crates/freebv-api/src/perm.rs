//! Permissions and roles.
//!
//! A role is a named set of permissions. The server ships four built-in roles
//! (admin, moderator, uploader, reader); admins can change what each may do
//! and add their own. Permissions are dotted strings rather than a closed
//! enum so that future plugins can register their own (`plugin.<name>.<what>`)
//! without a protocol change.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// One thing a role may do, such as `blob.upload`.
///
/// Lowercase ASCII letters, digits, `_` and `.`, 3 to 64 characters, at
/// least one dot, no empty segments.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Permission(String);

impl Permission {
    pub fn new(s: impl Into<String>) -> Result<Self, PermissionError> {
        let s = s.into();
        let ok_len = (3..=64).contains(&s.len());
        let ok_chars = s
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.');
        let ok_segments = s.contains('.') && s.split('.').all(|seg| !seg.is_empty());
        if ok_len && ok_chars && ok_segments {
            Ok(Self(s))
        } else {
            Err(PermissionError(s))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this permission is defined by the server itself rather than a
    /// plugin.
    pub fn is_builtin(&self) -> bool {
        builtin::ALL.contains(&self.0.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid permission name: {0:?}")]
pub struct PermissionError(String);

impl TryFrom<String> for Permission {
    type Error = PermissionError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl From<Permission> for String {
    fn from(p: Permission) -> Self {
        p.0
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Permission({})", self.0)
    }
}

/// Built-in permission names.
pub mod builtin {
    /// Browse, search and download what the caller may see.
    pub const READ: &str = "content.read";
    /// Send files, notes or readings for review.
    pub const SUBMIT: &str = "content.submit";
    /// Publish directly without review.
    pub const UPLOAD: &str = "content.upload";
    /// Keep private files within the per-user limit.
    pub const PRIVATE_FILES: &str = "private.files";
    /// Keep private notes and readings within the per-user limit.
    pub const PRIVATE_NOTES: &str = "private.notes";
    /// Review submissions and join requests.
    pub const REVIEW: &str = "moderation.review";
    /// Edit or remove anyone's public content, hide or block files.
    pub const MODERATE: &str = "moderation.content";
    /// Suspend users and mark trusted users.
    pub const MODERATE_USERS: &str = "moderation.users";
    /// Invite people to the server, within the monthly limit.
    pub const INVITE: &str = "users.invite";
    /// Invite without the monthly limit, choose the new account's role, and
    /// skip review of invited accounts.
    pub const INVITE_UNLIMITED: &str = "users.invite_unlimited";
    /// Create, edit and delete users and change their roles.
    pub const MANAGE_USERS: &str = "admin.users";
    /// Edit roles and their permissions.
    pub const MANAGE_ROLES: &str = "admin.roles";
    /// Change server settings.
    pub const MANAGE_SETTINGS: &str = "admin.settings";
    /// Change and migrate storage.
    pub const MANAGE_STORAGE: &str = "admin.storage";
    /// Read the audit log.
    pub const AUDIT: &str = "admin.audit";
    /// Use server-shared AI help.
    pub const AI_USE: &str = "ai.use";
    /// Block people from AI and give or take their credits.
    pub const AI_MODERATE: &str = "ai.moderate";
    /// Change AI settings and the server's API key.
    pub const AI_ADMIN: &str = "ai.admin";
    /// Install, update, configure and remove plugins.
    pub const MANAGE_PLUGINS: &str = "admin.plugins";

    pub const ALL: &[&str] = &[
        READ,
        SUBMIT,
        UPLOAD,
        PRIVATE_FILES,
        PRIVATE_NOTES,
        REVIEW,
        MODERATE,
        MODERATE_USERS,
        INVITE,
        INVITE_UNLIMITED,
        MANAGE_USERS,
        MANAGE_ROLES,
        MANAGE_SETTINGS,
        MANAGE_STORAGE,
        AUDIT,
        AI_USE,
        AI_MODERATE,
        AI_ADMIN,
        MANAGE_PLUGINS,
    ];
}

/// Role name, such as `admin` or an admin-made `trusted_uploader`.
pub type RoleName = String;

/// The built-in role names.
pub mod roles {
    pub const ADMIN: &str = "admin";
    pub const MODERATOR: &str = "moderator";
    pub const UPLOADER: &str = "uploader";
    pub const READER: &str = "reader";
    /// People without an account who send something for review (see
    /// `Settings::guest_submissions`). Never given to a real account.
    pub const GUEST: &str = "guest";
}

/// A role and what it may do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: RoleName,
    pub permissions: BTreeSet<Permission>,
    /// Built-in roles can be edited but not deleted or renamed.
    pub builtin: bool,
}

impl Role {
    pub fn allows(&self, perm: &str) -> bool {
        self.permissions.iter().any(|p| p.as_str() == perm)
    }
}

/// The roles a new server starts with.
pub fn default_roles() -> Vec<Role> {
    use builtin::*;
    let role = |name: &str, perms: &[&str]| Role {
        name: name.to_owned(),
        permissions: perms
            .iter()
            .map(|p| Permission::new(*p).expect("built-in permission names are valid"))
            .collect(),
        builtin: true,
    };
    let reader = [READ, SUBMIT, PRIVATE_NOTES, AI_USE];
    let uploader = [READ, SUBMIT, PRIVATE_NOTES, UPLOAD, PRIVATE_FILES, AI_USE];
    let moderator = [
        READ,
        SUBMIT,
        PRIVATE_NOTES,
        UPLOAD,
        PRIVATE_FILES,
        REVIEW,
        MODERATE,
        MODERATE_USERS,
        INVITE,
        AI_USE,
        AI_MODERATE,
    ];
    vec![
        role(roles::ADMIN, ALL),
        role(roles::MODERATOR, &moderator),
        role(roles::UPLOADER, &uploader),
        role(roles::READER, &reader),
        role(roles::GUEST, &[SUBMIT]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_valid_and_admin_has_all() {
        let roles = default_roles();
        let admin = roles.iter().find(|r| r.name == "admin").unwrap();
        for p in builtin::ALL {
            assert!(Permission::new(*p).unwrap().is_builtin());
            assert!(admin.allows(p));
        }
        let mods = roles.iter().find(|r| r.name == "moderator").unwrap();
        assert!(!mods.allows(builtin::MANAGE_SETTINGS));
        assert!(!mods.allows(builtin::MANAGE_ROLES));
        let reader = roles.iter().find(|r| r.name == "reader").unwrap();
        assert!(reader.allows(builtin::SUBMIT));
        assert!(!reader.allows(builtin::UPLOAD));
        assert!(reader.allows(builtin::AI_USE));
        assert!(!reader.allows(builtin::AI_MODERATE));
        assert!(mods.allows(builtin::AI_MODERATE));
        assert!(!mods.allows(builtin::AI_ADMIN));
        let guest = roles.iter().find(|r| r.name == "guest").unwrap();
        assert!(!guest.allows(builtin::AI_USE));
    }

    #[test]
    fn permission_names() {
        assert!(Permission::new("plugin.notes_ai.run").is_ok());
        for bad in [
            "",
            "admin",
            "a..b",
            ".ab",
            "ab.",
            "Admin.x",
            "a b.c",
            "a/b.c",
            &"a.".repeat(40),
        ] {
            assert!(Permission::new(bad).is_err(), "{bad:?}");
        }
        assert!(serde_json::from_str::<Permission>("\"x\"").is_err());
    }
}
