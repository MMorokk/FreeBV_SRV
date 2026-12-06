//! Devices on a server: a product with its boardviews and PDFs.
//!
//! The device itself is the shared [`freebv_proto::Device`] the app keeps
//! locally, so a device moves between the app and a server unchanged. The
//! server adds who owns it and who may see it.
//!
//! - `GET /api/v1/devices?q=&mine=&cursor=&limit=` lists devices the caller
//!   may see: public ones and the caller's own.
//! - `GET /api/v1/devices/{id}` one device.
//! - `POST /api/v1/devices` adds one ([`SaveDevice`]); every file must be
//!   uploaded first and readable by the caller.
//! - `PUT /api/v1/devices/{id}` replaces one (owner, or moderators for
//!   non-private devices).
//! - `DELETE /api/v1/devices/{id}`.
//!
//! Files are downloaded with `GET /api/v1/blobs/{hash}?device={id}`; the
//! device id is what grants access to a file of an unlisted device.

use serde::{Deserialize, Serialize};

pub use freebv_proto::{Device, DeviceFile, FileKind, Id, Licence};

/// Most files in one device.
pub const MAX_FILES: usize = 500;
/// Most tags on one device.
pub const MAX_TAGS: usize = 32;
/// Most devices in one list reply.
pub const MAX_LIST: u32 = 200;

/// Who may see a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Only the owner. Counts toward the owner's private limit.
    #[default]
    Private,
    /// Anyone who can read the server and has the link (the device id); not
    /// listed or searchable.
    Unlisted,
    /// Everyone who can read the server.
    Public,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Unlisted => "unlisted",
            Self::Public => "public",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "private" => Some(Self::Private),
            "unlisted" => Some(Self::Unlisted),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// `POST /api/v1/devices` and `PUT /api/v1/devices/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SaveDevice {
    pub device: Device,
    #[serde(default)]
    pub visibility: Visibility,
}

/// A device as the server keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// File sizes are the server's; `meta.author` is the owner's name.
    pub device: Device,
    pub visibility: Visibility,
    /// Owner's username; empty if the account was deleted.
    pub owner: String,
    /// Whether the caller may change it (and, unless it came through a
    /// group share, delete it).
    pub can_edit: bool,
    /// Groups it is shared with; only its owner sees them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<crate::group::DeviceShare>,
    /// People whose submissions were published into it, most first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributors: Vec<crate::submission::Contributor>,
    /// Public notes, reading sets and readings it has
    /// (`GET /api/v1/devices/{id}/records`).
    #[serde(default)]
    pub public_records: u32,
}

/// One line of a device list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub id: Id,
    pub name: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub board_number: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub visibility: Visibility,
    pub owner: String,
    pub boardviews: u32,
    pub pdfs: u32,
    pub files: u32,
    /// Sum of the original file sizes, bytes.
    pub size: u64,
    pub updated_ms: u64,
}

impl DeviceSummary {
    pub fn of(d: &Device, visibility: Visibility, owner: &str) -> Self {
        Self {
            id: d.id,
            name: d.name.clone(),
            brand: d.brand.clone(),
            model: d.model.clone(),
            board_number: d.board_number.clone(),
            tags: d.tags.clone(),
            visibility,
            owner: owner.to_owned(),
            boardviews: d.boardviews().count() as u32,
            pdfs: d.pdfs().count() as u32,
            files: d.files.len() as u32,
            size: d.files.iter().map(|f| f.size).sum(),
            updated_ms: d.meta.updated_ms,
        }
    }
}

/// `GET /api/v1/devices` query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceQuery {
    /// Words that must all appear in the name, brand, model, board number,
    /// tags or file names (case is ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    /// Only the caller's own devices.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mine: bool,
    /// `next` from the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `GET /api/v1/devices` reply, newest change first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    pub devices: Vec<DeviceSummary>,
    /// Pass as `cursor` for the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

fn text_ok(s: &str, max: usize, may_be_empty: bool) -> bool {
    (may_be_empty || !s.trim().is_empty())
        && s.chars().count() <= max
        && !s.chars().any(char::is_control)
}

/// Checks a device before it is saved. The message names the bad field.
pub fn validate(d: &Device) -> Result<(), String> {
    if !text_ok(&d.name, 200, false) {
        return Err("name: 1 to 200 characters, no control characters".into());
    }
    for (field, v) in [
        ("brand", &d.brand),
        ("model", &d.model),
        ("board_number", &d.board_number),
    ] {
        if !text_ok(v, 100, true) {
            return Err(format!("{field}: at most 100 characters"));
        }
    }
    if d.tags.len() > MAX_TAGS || d.tags.iter().any(|t| !text_ok(t, 40, false)) {
        return Err(format!("tags: at most {MAX_TAGS}, each 1 to 40 characters"));
    }
    if d.files.len() > MAX_FILES {
        return Err(format!("files: at most {MAX_FILES}"));
    }
    let mut seen = std::collections::HashSet::new();
    for f in &d.files {
        if !seen.insert(f.blob) {
            return Err(format!("files: {} is listed twice", f.blob));
        }
        if !text_ok(&f.name, 255, false) || f.name.contains(['/', '\\']) {
            return Err("file name: 1 to 255 characters, no slashes".into());
        }
        if !text_ok(&f.label, 100, true) {
            return Err("file label: at most 100 characters".into());
        }
    }
    if d.meta.is_deleted() {
        return Err("a deleted device can't be saved; delete it instead".into());
    }
    Ok(())
}

/// The lowercase text a device is found by.
pub fn search_text(d: &Device) -> String {
    let mut s = String::new();
    for part in [&d.name, &d.brand, &d.model, &d.board_number] {
        s.push_str(part);
        s.push('\n');
    }
    for t in &d.tags {
        s.push_str(t);
        s.push('\n');
    }
    for f in &d.files {
        s.push_str(&f.name);
        s.push('\n');
        s.push_str(&f.label);
        s.push('\n');
    }
    s.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use freebv_proto::BlobId;

    fn file(name: &str) -> DeviceFile {
        DeviceFile {
            blob: BlobId::of(name.as_bytes()),
            name: name.into(),
            size: 1,
            kind: FileKind::Boardview,
            licence: Licence::Unknown,
            label: String::new(),
        }
    }

    #[test]
    fn validation() {
        let mut d = Device::new("MacBook A2338");
        d.files.push(file("a.brd"));
        assert!(validate(&d).is_ok());
        let mut bad = d.clone();
        bad.name = " ".into();
        assert!(validate(&bad).is_err());
        let mut bad = d.clone();
        bad.files.push(file("a.brd"));
        assert!(validate(&bad).unwrap_err().contains("twice"));
        let mut bad = d.clone();
        bad.files[0].name = "../x".into();
        assert!(validate(&bad).is_err());
        let mut bad = d.clone();
        bad.tags = vec!["x".into(); MAX_TAGS + 1];
        assert!(validate(&bad).is_err());
        let mut bad = d;
        bad.meta.delete();
        assert!(validate(&bad).is_err());
    }

    #[test]
    fn wire_format() {
        let d = Device::new("X");
        let s = SaveDevice {
            device: d,
            visibility: Visibility::Unlisted,
        };
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains(r#""visibility":"unlisted""#), "{j}");
        assert_eq!(serde_json::from_str::<SaveDevice>(&j).unwrap(), s);
        let q: DeviceQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q, DeviceQuery::default());
    }

    #[test]
    fn search_text_has_everything() {
        let mut d = Device::new("MacBook Pro");
        d.board_number = "820-02020".into();
        d.tags.push("M1".into());
        d.files.push(file("Schematic.PDF"));
        let s = search_text(&d);
        for w in ["macbook", "820-02020", "m1", "schematic.pdf"] {
            assert!(s.contains(w), "{w}");
        }
    }
}
