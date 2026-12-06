//! Notes and readings sync: a user's own notes, reading sets and readings,
//! kept on the server so every computer they sign in from has them.
//!
//! - `POST /api/v1/sync` with [`SyncPush`] sends records changed on this
//!   computer. Each record is merged on its own, last writer wins
//!   ([`freebv_proto::merge::newer`]), exactly as the app merges, so pushing
//!   an old copy never overwrites a newer one and pushing twice is harmless.
//! - `GET /api/v1/sync?since=<cursor>` returns the records that changed on
//!   the server after `cursor`, oldest change first. Start from 0; keep the
//!   reply's `cursor` and ask again while `more` is true.
//!
//! Deletes travel as tombstones (records with `deleted_ms` set). Records
//! are private to their owner; sharing them comes with groups. Photos must
//! be uploaded (as private files) before a note naming them is pushed.

use serde::{Deserialize, Serialize};

use crate::freebv_proto::{BlobId, Id, Note, Reading, ReadingSet, Record};

/// Most records in one push or one page.
pub const MAX_ITEMS: usize = 1000;
/// Largest record, as JSON.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// One note, reading set or reading.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub enum SyncRecord {
    Note(Note),
    Set(ReadingSet),
    Reading(Reading),
}

impl SyncRecord {
    pub fn id(&self) -> Id {
        match self {
            Self::Note(r) => r.id(),
            Self::Set(r) => r.id(),
            Self::Reading(r) => r.id(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Note(_) => "note",
            Self::Set(_) => "set",
            Self::Reading(_) => "reading",
        }
    }

    pub fn meta(&self) -> &crate::freebv_proto::Meta {
        match self {
            Self::Note(r) => r.meta(),
            Self::Set(r) => r.meta(),
            Self::Reading(r) => r.meta(),
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.meta().is_deleted()
    }

    /// Which copy wins when both sides changed the record.
    pub fn newer(&self, other: &SyncRecord) -> std::cmp::Ordering {
        use crate::freebv_proto::merge::newer;
        match (self, other) {
            (Self::Note(a), Self::Note(b)) => newer(a, b),
            (Self::Set(a), Self::Set(b)) => newer(a, b),
            (Self::Reading(a), Self::Reading(b)) => newer(a, b),
            // Different kinds never share an id; keep what is there.
            _ => std::cmp::Ordering::Less,
        }
    }
}

/// A record and the boardview it belongs to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncItem {
    pub board: BlobId,
    #[serde(flatten)]
    pub record: SyncRecord,
}

/// `POST /api/v1/sync`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncPush {
    pub items: Vec<SyncItem>,
}

/// Reply to a push.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushed {
    /// Records the server took (new, or newer than its copy).
    pub stored: u32,
    /// Space the user's records take on the server, and the limit, bytes.
    pub used: u64,
    pub quota: u64,
}

/// `GET /api/v1/sync?since=&limit=`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncQuery {
    #[serde(default)]
    pub since: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One page of changes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncPage {
    pub items: Vec<SyncItem>,
    /// Pass as `since` next time.
    pub cursor: u64,
    /// More changes are waiting; ask again now.
    pub more: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebv_proto::Target;

    #[test]
    fn wire_form() {
        let n = Note::new(Target::Board, "reflowed U7");
        let item = SyncItem {
            board: BlobId::from_bytes([7; 32]),
            record: SyncRecord::Note(n.clone()),
        };
        let j = serde_json::to_value(&item).unwrap();
        assert_eq!(j["kind"], "note");
        assert_eq!(j["record"]["text"], "reflowed U7");
        assert!(j["board"].as_str().unwrap().starts_with("0707"));
        let back: SyncItem = serde_json::from_value(j).unwrap();
        assert_eq!(back, item);
        assert_eq!(back.record.id(), n.id);
    }

    #[test]
    fn newer_wins() {
        let mut a = Note::new(Target::Board, "a");
        let mut b = a.clone();
        b.text = "b".into();
        b.meta.updated_ms = a.meta.updated_ms + 5;
        let (ra, rb) = (SyncRecord::Note(a.clone()), SyncRecord::Note(b));
        assert_eq!(rb.newer(&ra), std::cmp::Ordering::Greater);
        a.meta.delete();
        a.meta.updated_ms += 100;
        assert_eq!(
            SyncRecord::Note(a).newer(&rb),
            std::cmp::Ordering::Greater,
            "a later delete wins"
        );
    }
}
