//! Time-based one-time passwords (RFC 6238): SHA-1, 6 digits, 30 seconds,
//! the settings every authenticator app understands.

use hmac::{Hmac, Mac};
use sha1::Sha1;

pub const STEP: u64 = 30;
const DIGITS: u32 = 6;

/// The code for one time step.
pub fn code_at(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = usize::from(h[19] & 0xf);
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(DIGITS)
}

/// Checks `code` against the current step and one step either side. Returns
/// the matching step, which must be greater than `last_used` so a code can't
/// be replayed.
pub fn verify(secret: &[u8], code: &str, now: u64, last_used: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let cur = now / STEP;
    let mut found = None;
    // Check all three steps so timing doesn't reveal which one matched.
    for step in [cur.saturating_sub(1), cur, cur + 1] {
        if code_at(secret, step) == want && step > last_used {
            found = Some(step);
        }
    }
    found
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding, as authenticator apps expect.
pub fn base32(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn unbase32(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// `otpauth://` link for authenticator apps (and QR codes).
pub fn otpauth_url(issuer: &str, user: &str, secret_b32: &str) -> String {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits=6&period=30",
        enc(issuer),
        enc(user),
        enc(issuer)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1, last 6 digits.
        let key = b"12345678901234567890";
        for (t, want) in [
            (59u64, 287_082),
            (1_111_111_109, 81_804),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
        ] {
            assert_eq!(code_at(key, t / STEP), want, "t={t}");
        }
    }

    #[test]
    fn verify_window_and_replay() {
        let key = b"12345678901234567890";
        let now = 1_234_567_890;
        let c = format!("{:06}", code_at(key, now / STEP));
        let step = verify(key, &c, now, 0).unwrap();
        assert_eq!(verify(key, &c, now, step), None, "replay");
        let prev = format!("{:06}", code_at(key, now / STEP - 1));
        assert!(verify(key, &prev, now, 0).is_some());
        let old = format!("{:06}", code_at(key, now / STEP - 2));
        assert!(verify(key, &old, now, 0).is_none());
        for bad in ["", "12345", "1234567", "abcdef", "12 456"] {
            assert!(verify(key, bad, now, 0).is_none());
        }
    }

    #[test]
    fn base32_round_trip() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(unbase32("MZXW6YTBOI").unwrap(), b"foobar");
        let r = crate::auth::random::<20>();
        assert_eq!(unbase32(&base32(&r)).unwrap(), r);
    }
}
