//! Accounts and sessions.

use serde::{Deserialize, Serialize};

/// Shortest password accepted.
pub const MIN_PASSWORD_LEN: usize = 10;
/// Longest password accepted; caps the cost of hashing.
pub const MAX_PASSWORD_LEN: usize = 256;

/// Usernames: 3 to 32 of `a-z 0-9 _ - .`, starting with a letter or digit.
pub fn valid_username(name: &str) -> bool {
    let b = name.as_bytes();
    (3..=32).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'.')
        })
}

/// Length check only; the server adds no composition rules.
pub fn valid_password(pw: &str) -> bool {
    (MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&pw.chars().count())
        && pw.len() <= 4 * MAX_PASSWORD_LEN
}

/// `POST /api/v1/setup`: create the first admin with the one-time setup
/// token the server printed when it first started.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupRequest {
    pub setup_token: String,
    pub username: String,
    pub password: String,
}

/// `POST /api/v1/auth/login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// Shown in the user's session list, such as "Bench PC".
    #[serde(default)]
    pub device_name: String,
    /// The current code from the user's authenticator app, when they have
    /// two-factor sign-in on. Without it such a login fails with
    /// `two_factor_required`.
    #[serde(default)]
    pub totp: Option<String>,
}

/// Reply to a successful login or setup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Bearer token for `Authorization: Bearer <token>`. Only its hash is
    /// stored on the server.
    pub token: String,
    pub user: Me,
}

/// `GET /api/v1/me`: the signed-in user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub id: String,
    pub username: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub private_files_used: u64,
    pub private_files_quota: u64,
    /// Bytes the user's synced notes and readings take, and their limit.
    #[serde(default)]
    pub private_notes_used: u64,
    #[serde(default)]
    pub private_notes_quota: u64,
    /// Two-factor sign-in is on for this account.
    #[serde(default)]
    pub two_factor: bool,
}

/// `POST /api/v1/me/two-factor/begin`: needs the password again, so a
/// stolen session can't lock the owner out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordCheck {
    pub password: String,
}

/// A new authenticator secret. It takes effect after
/// `POST /api/v1/me/two-factor/enable` with a code from the app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoFactorSecret {
    /// Base32, for typing into an authenticator app.
    pub secret: String,
    /// `otpauth://` link, for a QR code.
    pub otpauth_url: String,
}

/// A code from the authenticator app: `POST /api/v1/me/two-factor/enable`
/// and `POST /api/v1/auth/two-factor` (re-check before admin work).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
}

/// `POST /api/v1/me/two-factor/disable`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisableTwoFactor {
    pub password: String,
    pub code: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["bob", "shop-bench_2", "a.b"] {
            assert!(valid_username(ok), "{ok}");
        }
        for bad in [
            "",
            "ab",
            "Bob",
            "_bob",
            "bo b",
            "bob/..",
            &"a".repeat(33),
            "bób",
        ] {
            assert!(!valid_username(bad), "{bad}");
        }
    }

    #[test]
    fn passwords() {
        assert!(!valid_password("short"));
        assert!(valid_password("correct horse battery"));
        assert!(!valid_password(&"x".repeat(257)));
    }
}
