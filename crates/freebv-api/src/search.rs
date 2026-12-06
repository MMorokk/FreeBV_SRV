//! `GET /api/v1/search?q=&limit=`: finds devices by their name, board
//! number and tags, and by what is inside their files: part names and
//! values and net names from boardviews, and text from PDFs.
//!
//! Words must all match (in any of those places). Only devices the caller
//! may list are searched: public ones and the caller's own.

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
