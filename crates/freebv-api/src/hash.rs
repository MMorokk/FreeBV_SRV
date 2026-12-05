//! File ids: the BLAKE3-256 hash of a file's original bytes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// BLAKE3-256 hash of a file's original, uncompressed bytes.
///
/// Written as exactly 64 lowercase hex characters, the same form the FreeBV
/// app uses for its `BlobId`. Parsing refuses anything else (uppercase,
/// other lengths, separators), so one file has exactly one spelling and the
/// string is always safe to use in a storage path.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobHash([u8; 32]);

impl BlobHash {
    /// Wraps raw hash bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw hash bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The 64-character lowercase hex form.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(HEX[usize::from(b >> 4)] as char);
            s.push(HEX[usize::from(b & 0xf)] as char);
        }
        s
    }
}

/// Why a string is not a valid [`BlobHash`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlobHashError {
    #[error("a blob hash is 64 hex characters, got {0}")]
    Length(usize),
    #[error("a blob hash may only contain 0-9 and a-f")]
    Character,
}

impl FromStr for BlobHash {
    type Err = BlobHashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b = s.as_bytes();
        if b.len() != 64 {
            return Err(BlobHashError::Length(b.len()));
        }
        fn nibble(c: u8) -> Result<u8, BlobHashError> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                _ => Err(BlobHashError::Character),
            }
        }
        let mut out = [0u8; 32];
        for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
            out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobHash({})", self.to_hex())
    }
}

impl Serialize for BlobHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for BlobHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

    #[test]
    fn round_trips() {
        let h: BlobHash = ABC.parse().unwrap();
        assert_eq!(h.to_string(), ABC);
        let j = serde_json::to_string(&h).unwrap();
        assert_eq!(j, format!("\"{ABC}\""));
        assert_eq!(serde_json::from_str::<BlobHash>(&j).unwrap(), h);
    }

    #[test]
    fn refuses_other_spellings() {
        assert_eq!(
            ABC.to_uppercase().parse::<BlobHash>(),
            Err(BlobHashError::Character)
        );
        assert_eq!(
            ABC[..62].parse::<BlobHash>(),
            Err(BlobHashError::Length(62))
        );
        assert!(format!("{ABC}0").parse::<BlobHash>().is_err());
        assert!("../".repeat(21).parse::<BlobHash>().is_err());
        let mut odd = ABC.to_string();
        odd.replace_range(10..11, "g");
        assert!(odd.parse::<BlobHash>().is_err());
        // Multi-byte characters must not slip through the byte length check.
        assert!("é".repeat(32).parse::<BlobHash>().is_err());
    }
}
