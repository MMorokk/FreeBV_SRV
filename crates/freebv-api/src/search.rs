//! `GET /api/v1/search?q=&limit=`: finds devices by their name, board
//! number and tags, and by what is inside their files: part names and
//! values and net names from boardviews, and text from PDFs.
//!
//! Words must all match (in any of those places). Only devices the caller
//! may list are searched: public ones and the caller's own.
//!
//! `GET /api/v1/search/notes` ([`NoteQuery`] -> [`NoteResults`]): finds
//! community notes, the ones published with public devices. Notes people
//! sync for themselves, and notes of devices that are not public, are never
//! searched, not even for their owner. Servers that have it list
//! [`NOTES_FEATURE`] in `ServerInfo::features`.

use freebv_proto::{BlobId, Id, Target};
use serde::{Deserialize, Serialize};

use crate::device::DeviceSummary;

/// Most hits in one reply.
pub const MAX_HITS: u32 = 100;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One device found, with what matched inside it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub device: DeviceSummary,
    pub score: f32,
    /// Matching part names (`U3100`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<String>,
    /// Matching part values or packages (`CD3217`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Matching net names (`PP3V3_S5`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nets: Vec<String>,
    /// Text around matches in the device's PDFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text: Vec<TextMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextMatch {
    /// File name of the PDF.
    pub file: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchResults {
    pub hits: Vec<SearchHit>,
    /// Files the server has not read yet; they will be searchable soon.
    #[serde(default)]
    pub pending: u32,
}

/// In `ServerInfo::features` when the server can search notes.
pub const NOTES_FEATURE: &str = "notes_search";

/// Most notes in one reply.
pub const MAX_NOTES: u32 = 50;

/// Longest text of a note in a reply, in characters; the rest is left out.
pub const MAX_NOTE_TEXT: usize = 2000;

/// Looks for notes with any of the words of `q`, best first. A note
/// matches by its text, its tags and the part, pin or net it is on; the
/// device's name and board number count a little.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteQuery {
    #[serde(default)]
    pub q: String,
    /// The board file open in the app: its notes come first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<BlobId>,
    /// Only notes of `board`. `q` may then be empty, for all of them.
    #[serde(default)]
    pub board_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// A community note.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoteHit {
    pub device: Id,
    pub device_name: String,
    #[serde(default)]
    pub board_number: String,
    /// The board file the note is about.
    pub board: BlobId,
    /// It is the file asked for in [`NoteQuery::board`].
    #[serde(default)]
    pub same_board: bool,
    pub note: Id,
    pub target: Target,
    pub text: String,
    /// Who sent it in; empty when the account is gone.
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub updated_ms: u64,
    /// How many photos it has.
    #[serde(default)]
    pub photos: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NoteResults {
    pub notes: Vec<NoteHit>,
}
