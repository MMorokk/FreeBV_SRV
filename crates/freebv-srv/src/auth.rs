//! Passwords, tokens and the setup token.

use std::sync::Arc;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use tokio::sync::Semaphore;

/// Random bytes from the OS.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // The OS random source failing means nothing secure can be done.
    getrandom::fill(&mut b).expect("the operating system's random source failed");
    b
}

/// A new bearer token: 256 random bits, base64url.
pub fn new_token() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random::<32>())
}

/// What the database stores for a token. Tokens are long and random, so a
/// fast hash is enough and lookups stay cheap.
pub fn token_hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// A random id for users and other records: 128 bits, hex.
pub fn new_id() -> String {
    hex::encode(random::<16>())
}

fn argon() -> Argon2<'static> {
    // OWASP's Argon2id baseline: 19 MiB, 2 passes, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, None).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes passwords on a few blocking threads, so a burst of logins can't
/// take every CPU or starve other requests.
#[derive(Clone, Debug)]
pub struct PasswordPool {
    permits: Arc<Semaphore>,
    /// Checked when the username doesn't exist, so a missing user takes as
    /// long as a wrong password.
    dummy: Arc<str>,
}

impl PasswordPool {
    pub fn new(threads: usize) -> Self {
        let dummy = hash_now("freebv dummy password").unwrap_or_default();
        Self {
            permits: Arc::new(Semaphore::new(threads.max(1))),
            dummy: dummy.into(),
        }
    }

    pub async fn hash(&self, password: String) -> Option<String> {
        let _p = self.permits.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || hash_now(&password))
            .await
            .ok()?
    }

    /// Checks `password` against `phc`, or against a dummy hash when `phc` is
    /// `None`, which always fails.
    pub async fn verify(&self, password: String, phc: Option<String>) -> bool {
        let Ok(_p) = self.permits.acquire().await else {
            return false;
        };
        let real = phc.is_some();
        let phc = phc.unwrap_or_else(|| self.dummy.to_string());
        let ok = tokio::task::spawn_blocking(move || {
            PasswordHash::new(&phc)
                .map(|h| argon().verify_password(password.as_bytes(), &h).is_ok())
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        ok && real
    }
}

fn hash_now(password: &str) -> Option<String> {
    let salt = SaltString::encode_b64(&random::<16>()).ok()?;
    argon()
        .hash_password(password.as_bytes(), &salt)
        .ok()
        .map(|h| h.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hash_and_verify() {
        let p = PasswordPool::new(1);
        let h = p.hash("correct horse battery".into()).await.unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(
            p.verify("correct horse battery".into(), Some(h.clone()))
                .await
        );
        assert!(!p.verify("wrong".into(), Some(h)).await);
        assert!(!p.verify("freebv dummy password".into(), None).await);
    }

    #[test]
    fn tokens_are_unique_and_long() {
        let a = new_token();
        assert_eq!(a.len(), 43);
        assert_ne!(a, new_token());
        assert_ne!(token_hash(&a), token_hash(&new_token()));
    }
}
