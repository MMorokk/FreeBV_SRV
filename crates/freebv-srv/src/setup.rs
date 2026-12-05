//! The one-time setup token that creates the first admin.
//!
//! On a server with no users, `freebv-srv` makes a random token, stores its
//! hash and prints the token once. Whoever holds it can create the first
//! admin from FreeBV. This avoids "first person to sign up becomes admin",
//! which on a public address could be anyone.

use rusqlite::Connection;

use crate::auth::{new_token, token_hash};
use crate::db::{self, DbError};

const KEY: &str = "setup_token_hash";

/// Makes a new setup token if the server has no users. Returns it so the
/// caller can print it; `None` when setup is already done.
pub fn ensure_token(c: &Connection) -> Result<Option<String>, DbError> {
    if db::user_count(c)? != 0 {
        db::set_meta(c, KEY, None)?;
        return Ok(None);
    }
    let token = new_token();
    db::set_meta(c, KEY, Some(&hex::encode(token_hash(&token))))?;
    Ok(Some(token))
}

/// Checks a setup token and, if it is right, removes it so it works once.
pub fn check_and_clear(c: &Connection, token: &str) -> Result<bool, DbError> {
    let Some(stored) = db::meta(c, KEY)? else {
        return Ok(false);
    };
    let given = hex::encode(token_hash(token));
    // Comparing hashes of a random token: timing reveals nothing useful.
    if given != stored {
        return Ok(false);
    }
    db::set_meta(c, KEY, None)?;
    Ok(true)
}
