//! Error replies. Every failed request gets a JSON body of this shape.

use serde::{Deserialize, Serialize};

/// Machine-readable reason for a failed request.
///
/// Unknown codes from a newer server deserialize as [`ErrorCode::Other`], so
/// an older app keeps working.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Unauthenticated,
    /// Signed in, but the role lacks the permission.
    Forbidden,
    /// Missing, or exists but the caller may not know that.
    NotFound,
    Conflict,
    PayloadTooLarge,
    QuotaExceeded,
    HashMismatch,
    RateLimited,
    SetupRequired,
    /// Needs a fresh code from the authenticator app (or two-factor sign-in
    /// turned on first, for admin work on servers that require it).
    TwoFactorRequired,
    Internal,
    #[serde(other)]
    Other,
}

/// Body of every error reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct ApiError {
    pub code: ErrorCode,
    /// Human-readable, safe to show. Never contains secrets or paths.
    pub message: String,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_codes_are_other() {
        let e: ApiError = serde_json::from_str(r#"{"code":"brand_new","message":"x"}"#).unwrap();
        assert_eq!(e.code, ErrorCode::Other);
    }
}
