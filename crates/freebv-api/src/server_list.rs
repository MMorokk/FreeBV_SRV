//! Server lists: signed directories of public servers for the FreeBV server
//! browser.
//!
//! A list is a git repository (or any web folder) holding:
//!
//! - `servers.json`: a [`ServerList`], rebuilt by a scheduled job that asks
//!   every server for its `/api/v1/info` and drops the ones that stop
//!   answering;
//! - `servers.json.minisig`: its minisign signature;
//! - `minisign.pub`: the list's public key.
//!
//! The official list's key is built into FreeBV. For any other list FreeBV
//! shows the key on first import and remembers it; a list signed with
//! another key later is refused. A list only points at servers: it hosts no
//! files, and nothing in it is trusted beyond what the user then chooses to
//! add.

use serde::{Deserialize, Serialize};

use crate::info::ServerStats;
use crate::settings::{AllowedContent, CommunityLink, JoinMode};

/// The list format this crate writes and reads.
pub const FORMAT: u32 = 1;
/// File names inside a list folder.
pub const LIST_FILE: &str = "servers.json";
pub const SIG_FILE: &str = "servers.json.minisig";
pub const KEY_FILE: &str = "minisign.pub";
/// Largest list file FreeBV downloads.
pub const MAX_LIST_BYTES: u64 = 2 << 20;
/// Most servers in one list.
pub const MAX_SERVERS: usize = 5000;

/// `servers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerList {
    /// [`FORMAT`]. Newer formats are refused rather than half-read.
    pub format: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Where people add a server or report one (the list's repository).
    #[serde(default)]
    pub homepage: String,
    /// When the list was built, seconds since the Unix epoch.
    pub generated: i64,
    pub servers: Vec<ListedServer>,
}

/// One server in a list, as it described itself when last asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedServer {
    /// `https://host:port`.
    pub address: String,
    /// SHA-256 of a self-signed certificate (`AB:CD:…`); empty when the
    /// server has a publicly trusted certificate.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub join_mode: JoinMode,
    #[serde(default)]
    pub anonymous_read: bool,
    #[serde(default)]
    pub allowed_content: AllowedContent,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub community_links: Vec<CommunityLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<ServerStats>,
    /// `freebv-srv` version.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Set by the list's maintainers (region, speciality…).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Last time the server answered, seconds since the Unix epoch.
    pub last_seen: i64,
}

fn text_ok(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

impl ListedServer {
    /// Checks what the app will show. Bad entries are skipped, not fatal.
    pub fn is_valid(&self) -> bool {
        let addr_ok = self
            .address
            .strip_prefix("https://")
            .is_some_and(|r| !r.is_empty() && !r.contains(['/', '?', '#', '@', ' ']))
            && self.address.len() <= 300;
        let fp_ok = self.fingerprint.is_empty()
            || (self.fingerprint.len() == 95
                && self
                    .fingerprint
                    .split(':')
                    .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit())));
        addr_ok
            && fp_ok
            && !self.name.trim().is_empty()
            && text_ok(&self.name, 80)
            && text_ok(&self.description, 2000)
            && self.community_links.len() <= 20
            && self.community_links.iter().all(CommunityLink::is_valid)
            && self.tags.len() <= 16
            && self.tags.iter().all(|t| !t.is_empty() && text_ok(t, 32))
    }
}

/// Why a list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("this list uses format {0}; update FreeBV to read it")]
    NewerFormat(u32),
    #[error("not a server list: {0}")]
    Invalid(String),
}

impl ServerList {
    /// Parses a list and drops entries that fail [`ListedServer::is_valid`]
    /// or repeat an address.
    pub fn parse(json: &[u8]) -> Result<Self, ListError> {
        #[derive(Deserialize)]
        struct Head {
            format: u32,
        }
        let head: Head =
            serde_json::from_slice(json).map_err(|e| ListError::Invalid(e.to_string()))?;
        if head.format > FORMAT {
            return Err(ListError::NewerFormat(head.format));
        }
        let mut l: Self =
            serde_json::from_slice(json).map_err(|e| ListError::Invalid(e.to_string()))?;
        if l.name.trim().is_empty() || !text_ok(&l.name, 80) {
            return Err(ListError::Invalid("the list needs a short name".into()));
        }
        if l.servers.len() > MAX_SERVERS {
            return Err(ListError::Invalid(format!(
                "more than {MAX_SERVERS} servers"
            )));
        }
        let mut seen = std::collections::HashSet::new();
        l.servers
            .retain(|s| s.is_valid() && seen.insert(s.address.to_ascii_lowercase()));
        Ok(l)
    }
}

/// Where to fetch `servers.json` for a link someone pasted: a direct link to
/// the file, a folder, or a git repository page on GitHub, Codeberg,
/// GitLab or another Forgejo/Gitea host. Returns the candidates to try in
/// order; the key and signature sit next to the list file.
pub fn list_urls(link: &str) -> Result<Vec<String>, ListError> {
    let link = link.trim().trim_end_matches('/');
    let link = link.strip_suffix(".git").unwrap_or(link);
    let rest = link
        .strip_prefix("https://")
        .ok_or_else(|| ListError::Invalid("lists are fetched over https:// only".into()))?;
    if rest.is_empty() || rest.contains(['?', '#', '@', ' ']) || link.len() > 500 {
        return Err(ListError::Invalid("not a usable link".into()));
    }
    if link.ends_with(".json") {
        return Ok(vec![link.to_owned()]);
    }
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let repo = (parts.len() == 2).then(|| (parts[0], parts[1]));
    let mut v = Vec::new();
    match (host, repo) {
        ("github.com", Some((o, r))) => {
            v.push(format!(
                "https://raw.githubusercontent.com/{o}/{r}/HEAD/{LIST_FILE}"
            ));
        }
        ("gitlab.com", Some((o, r))) => {
            v.push(format!("https://gitlab.com/{o}/{r}/-/raw/HEAD/{LIST_FILE}"));
        }
        (h, Some((o, r))) => {
            // Forgejo and Gitea (Codeberg among them).
            for branch in ["main", "master"] {
                v.push(format!(
                    "https://{h}/{o}/{r}/raw/branch/{branch}/{LIST_FILE}"
                ));
            }
            v.push(format!("{link}/{LIST_FILE}"));
        }
        _ => v.push(format!("{link}/{LIST_FILE}")),
    }
    Ok(v)
}

/// The URL of a file next to the list file (its signature or key).
pub fn sibling(list_url: &str, file: &str) -> String {
    match list_url.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/{file}"),
        None => file.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(addr: &str) -> ListedServer {
        ListedServer {
            address: addr.into(),
            fingerprint: String::new(),
            name: "Repair Commons".into(),
            description: String::new(),
            join_mode: JoinMode::PublicOpen,
            anonymous_read: true,
            allowed_content: AllowedContent::Everything,
            community_links: Vec::new(),
            stats: None,
            version: "0.1.0".into(),
            tags: vec!["eu".into()],
            last_seen: 1,
        }
    }

    #[test]
    fn parse_drops_bad_and_repeated_entries() {
        let mut bad = entry("http://plain.example:8443");
        bad.name = "x".into();
        let mut fp = entry("https://b.example:8443");
        fp.fingerprint = vec!["AB"; 32].join(":");
        let l = ServerList {
            format: 1,
            name: "Test".into(),
            description: String::new(),
            homepage: String::new(),
            generated: 0,
            servers: vec![
                entry("https://a.example:8443"),
                entry("https://A.example:8443"),
                bad,
                fp,
            ],
        };
        let back = ServerList::parse(&serde_json::to_vec(&l).unwrap()).unwrap();
        let addrs: Vec<_> = back.servers.iter().map(|s| s.address.as_str()).collect();
        assert_eq!(addrs, ["https://a.example:8443", "https://b.example:8443"]);
        let newer = br#"{"format": 2, "name": "x", "generated": 0, "servers": []}"#;
        assert_eq!(ServerList::parse(newer), Err(ListError::NewerFormat(2)));
    }

    #[test]
    fn links_to_lists() {
        assert_eq!(
            list_urls("https://github.com/MMorokk/FreeBV-servers").unwrap(),
            ["https://raw.githubusercontent.com/MMorokk/FreeBV-servers/HEAD/servers.json"]
        );
        assert_eq!(
            list_urls("https://codeberg.org/someone/list.git").unwrap()[0],
            "https://codeberg.org/someone/list/raw/branch/main/servers.json"
        );
        assert_eq!(
            list_urls("https://gitlab.com/a/b/").unwrap()[0],
            "https://gitlab.com/a/b/-/raw/HEAD/servers.json"
        );
        assert_eq!(
            list_urls("https://example.org/lists/eu.json").unwrap(),
            ["https://example.org/lists/eu.json"]
        );
        assert!(list_urls("http://github.com/a/b").is_err());
        assert!(list_urls("https://user@github.com/a/b").is_err());
        assert_eq!(
            sibling("https://x.org/a/servers.json", SIG_FILE),
            "https://x.org/a/servers.json.minisig"
        );
    }
}
