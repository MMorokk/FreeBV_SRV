//! Submissions: anyone signed in sends boardviews, PDFs, notes and readings
//! for review; admins and moderators publish them.
//!
//! - Files go up first with `PUT /api/v1/blobs/{hash}?staged=true`, which
//!   needs only `content.submit`. Staged files are readable by the sender
//!   and by reviewers of a submission naming them, nobody else, and count
//!   toward the sender's `submission_space`.
//! - `POST /api/v1/submissions` ([`SubmitRequest`]) sends one. Trusted
//!   users are published straight away.
//! - `GET /api/v1/submissions?state=&mine=&cursor=&limit=` lists them:
//!   reviewers (`moderation.review`) see everyone's, others only their own.
//! - `GET /api/v1/submissions/{id}` one, with its notes and readings.
//! - `PUT /api/v1/submissions/{id}` the sender changes it while it is
//!   pending or sent back; it goes back to pending.
//! - `DELETE /api/v1/submissions/{id}` the sender withdraws it.
//! - `POST /api/v1/submissions/{id}/review` ([`Review`]) approves, asks for
//!   changes or rejects it.
//! - Files of a submission are downloaded with
//!   `GET /api/v1/blobs/{hash}?submission={id}`.
//!
//! Approving a new device publishes it as a public device credited to the
//! sender. Approving one aimed at an existing device adds the new files,
//! fills empty fields and adds tags; it never removes anything. Notes and
//! readings become the device's public notes
//! (`GET /api/v1/devices/{id}/records`).

use serde::{Deserialize, Serialize};

use crate::device::{Device, Id};
use crate::sync::SyncItem;

/// Most notes and readings in one submission.
pub const MAX_RECORDS: usize = 1000;
/// Longest message from the sender or the reviewer.
pub const MAX_MESSAGE: usize = 2000;
/// Most submissions in one list reply.
pub const MAX_LIST: u32 = 200;

/// Where a submission is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionState {
    /// Waiting for a reviewer.
    #[default]
    Pending,
    /// Sent back with a message; the sender can change it and send again.
    ChangesRequested,
    /// Published.
    Approved,
    /// Turned down with a reason; removed after the server's
    /// `rejected_keep_days`.
    Rejected,
}

impl SubmissionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ChangesRequested => "changes_requested",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "changes_requested" => Some(Self::ChangesRequested),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// The sender may still change or withdraw it.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::ChangesRequested)
    }
}

/// `POST /api/v1/submissions` and `PUT /api/v1/submissions/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmitRequest {
    /// An existing device to add to; `None` proposes a new device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Id>,
    /// The proposed device. For a `target`, only its files, empty fields
    /// and tags are used.
    pub device: Device,
    /// Notes, reading sets and readings, each picked by the sender. Their
    /// boards must be boardviews of the device (or of the target).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<SyncItem>,
    /// A note to the reviewers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// One submission as the server keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Submission {
    pub id: Id,
    /// Sender's username; empty if the account was deleted.
    pub submitter: String,
    pub state: SubmissionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Id>,
    /// The target device's name, when it still exists.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_name: String,
    pub device: Device,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<SyncItem>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// The reviewer's message (reason for a rejection, changes wanted).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_message: String,
    /// Reviewer's username, once decided or sent back.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reviewer: String,
    /// The device it was published as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Id>,
    /// Seconds since the Unix epoch.
    pub created: i64,
    pub updated: i64,
    /// What the automatic checks found, per file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<FileCheck>,
    /// Notes server plugins left when it was sent. A submission with notes
    /// always waits for a person, even from a trusted sender.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_notes: Vec<PluginNote>,
}

/// A server plugin's note on a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginNote {
    /// Plugin id.
    pub plugin: String,
    pub note: String,
}

/// The sandboxed parser's verdict on one submitted file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheck {
    pub blob: crate::BlobHash,
    /// `pending`, `done` or `failed`; absent for files that are not read
    /// (photos, other kinds).
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// One line of a submission list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionSummary {
    pub id: Id,
    pub submitter: String,
    pub state: SubmissionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Id>,
    pub name: String,
    pub files: u32,
    pub records: u32,
    /// Sum of the file sizes, bytes.
    pub size: u64,
    pub created: i64,
    pub updated: i64,
}

/// `GET /api/v1/submissions` query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SubmissionState>,
    /// Only the caller's own (reviewers see everyone's otherwise).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mine: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `GET /api/v1/submissions` reply, most recently changed first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionList {
    pub submissions: Vec<SubmissionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Submissions waiting for review on the whole server; only reviewers
    /// get it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<u32>,
}

/// What a reviewer decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewAction {
    Approve,
    RequestChanges,
    Reject,
}

/// `POST /api/v1/submissions/{id}/review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub action: ReviewAction,
    /// Shown to the sender. Needed when asking for changes or rejecting.
    #[serde(default)]
    pub message: String,
    /// [`Submission::updated`] of the version that was looked at. When
    /// given, the review is refused if the sender changed it since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<i64>,
}

/// Checks the parts of a submission the server does not look up.
pub fn validate(req: &SubmitRequest) -> Result<(), String> {
    crate::device::validate(&req.device)?;
    if req.target.is_none() && req.device.files.is_empty() {
        return Err("a new device needs at least one file".into());
    }
    if req.target.is_some() && req.device.files.is_empty() && req.records.is_empty() {
        return Err("nothing to add: no files, notes or readings".into());
    }
    if req.records.len() > MAX_RECORDS {
        return Err(format!("at most {MAX_RECORDS} notes and readings"));
    }
    if req.records.iter().any(|r| r.record.is_deleted()) {
        return Err("deleted notes and readings can't be submitted".into());
    }
    message_ok(&req.message)
}

/// Messages: up to [`MAX_MESSAGE`] characters; line breaks and tabs are
/// fine, other control characters are not.
pub fn message_ok(m: &str) -> Result<(), String> {
    let bad = m
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'));
    if m.chars().count() > MAX_MESSAGE || bad {
        return Err(format!("message: at most {MAX_MESSAGE} characters"));
    }
    Ok(())
}

/// A public note, reading set or reading of a device, as published from a
/// submission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicRecord {
    #[serde(flatten)]
    pub item: SyncItem,
    /// Username of whoever sent it; empty if the account was deleted.
    pub author: String,
}

/// `GET /api/v1/devices/{id}/records`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRecords {
    pub records: Vec<PublicRecord>,
}

/// Someone whose submissions were published into a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contributor {
    pub username: String,
    pub submissions: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebv_proto::{BlobId, DeviceFile, FileKind, Licence};

    fn req() -> SubmitRequest {
        let mut d = Device::new("Board");
        d.files.push(DeviceFile {
            blob: BlobId::of(b"x"),
            name: "x.brd".into(),
            size: 1,
            kind: FileKind::Boardview,
            licence: Licence::Unknown,
            label: String::new(),
        });
        SubmitRequest {
            target: None,
            device: d,
            records: Vec::new(),
            message: "first try".into(),
        }
    }

    #[test]
    fn checks() {
        assert!(validate(&req()).is_ok());
        let mut r = req();
        r.device.files.clear();
        assert!(validate(&r).is_err(), "new device without files");
        r.target = Some(Id::new());
        assert!(validate(&r).is_err(), "nothing to add");
        let mut r = req();
        r.message = "a\u{7}".into();
        assert!(validate(&r).is_err());
        r.message = "line\nnext".into();
        assert!(validate(&r).is_ok());
    }

    #[test]
    fn states_round_trip() {
        for s in [
            SubmissionState::Pending,
            SubmissionState::ChangesRequested,
            SubmissionState::Approved,
            SubmissionState::Rejected,
        ] {
            assert_eq!(SubmissionState::parse(s.as_str()), Some(s));
            let j = serde_json::to_string(&s).unwrap();
            assert_eq!(j, format!("\"{}\"", s.as_str()));
        }
        let q: SubmissionQuery = serde_json::from_str(r#"{"state":"pending"}"#).unwrap();
        assert_eq!(q.state, Some(SubmissionState::Pending));
    }
}
