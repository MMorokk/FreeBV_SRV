//! Admin and moderator endpoints, used by the admin panel in FreeBV.

use serde::{Deserialize, Serialize};

/// One user as the admin panel lists them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: String,
    pub username: String,
    pub role: String,
    pub suspended: bool,
    pub trusted: bool,
    pub private_files_used: u64,
    /// `None`: the server default applies.
    pub private_files_quota: Option<u64>,
    pub private_notes_quota: Option<u64>,
    pub bonus_bytes: u64,
    #[serde(default)]
    pub two_factor: bool,
    pub created: i64,
    /// Unix seconds of the most recent request, if any session exists.
    pub last_seen: Option<i64>,
}

/// `POST /api/v1/admin/users`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUser {
    pub username: String,
    pub password: String,
    /// Defaults to the server's default role.
    #[serde(default)]
    pub role: Option<String>,
}

/// `PATCH /api/v1/admin/users/{id}`. Only the fields given change.
///
/// Moderators may change only `suspended` and `trusted`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateUser {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub suspended: Option<bool>,
    #[serde(default)]
    pub trusted: Option<bool>,
    /// Set a new password; signs the user out everywhere.
    #[serde(default)]
    pub password: Option<String>,
    /// `Some(None)` returns the user to the server default.
    #[serde(default, with = "double_option")]
    pub private_files_quota: Option<Option<u64>>,
    #[serde(default, with = "double_option")]
    pub private_notes_quota: Option<Option<u64>>,
    #[serde(default)]
    pub bonus_bytes: Option<u64>,
    /// Turns off the user's two-factor sign-in, for someone who lost their
    /// authenticator. Signs them out everywhere.
    #[serde(default)]
    pub reset_two_factor: bool,
}

/// `PUT /api/v1/admin/roles/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleUpdate {
    pub permissions: Vec<String>,
}

/// One audit log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub actor: Option<String>,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// Lets JSON tell "leave unchanged" (field missing) from "clear" (`null`).
mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer, T: Serialize>(
        v: &Option<Option<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(inner) => inner.serialize(s),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Option<Option<T>>, D::Error> {
        Option::<T>::deserialize(d).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_null_means_default() {
        let u: UpdateUser = serde_json::from_str(r#"{"private_files_quota":null}"#).unwrap();
        assert_eq!(u.private_files_quota, Some(None));
        let u: UpdateUser = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(u.private_files_quota, None);
        let u: UpdateUser = serde_json::from_str(r#"{"private_files_quota":5}"#).unwrap();
        assert_eq!(u.private_files_quota, Some(Some(5)));
    }
}
