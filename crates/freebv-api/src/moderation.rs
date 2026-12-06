//! Moderation tools beyond the review queue.
//!
//! - `GET /api/v1/moderation/blocked` lists blocked files.
//! - `POST /api/v1/moderation/blocked` ([`BlockRequest`]) blocks a file by
//!   its hash: it can't be uploaded, submitted, added to a device or
//!   downloaded (except by moderators), and can be taken out of every
//!   device that lists it.
//! - `DELETE /api/v1/moderation/blocked/{hash}` lifts a block.
//!
//! All need `moderation.content`.

use serde::{Deserialize, Serialize};

use crate::BlobHash;

/// Longest reason for a block.
pub const MAX_REASON: usize = 500;

/// `POST /api/v1/moderation/blocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRequest {
    pub hash: BlobHash,
    /// Why, for the audit log and other moderators (a complaint, say).
    pub reason: String,
    /// Also take the file out of every device that lists it, and out of
    /// public notes' photos.
    #[serde(default)]
    pub remove_from_devices: bool,
}

/// A blocked file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedFile {
    pub hash: BlobHash,
    pub reason: String,
    /// Username of the moderator; empty if the account was deleted.
    pub blocked_by: String,
    /// Seconds since the Unix epoch.
    pub at: i64,
}

/// Reply to a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    pub file: BlockedFile,
    /// Devices the file was taken out of.
    pub devices_changed: u32,
}
