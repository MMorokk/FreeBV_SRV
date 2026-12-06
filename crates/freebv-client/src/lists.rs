//! Fetching and checking signed server lists (see
//! `freebv_api::server_list`).

use std::io::Read;

use freebv_api::server_list::{self, ServerList, KEY_FILE, MAX_LIST_BYTES, SIG_FILE};
use minisign_verify::{PublicKey, Signature};

use crate::{build_http, tls, ClientError, Result};

/// A list that passed its signature check.
#[derive(Debug, Clone)]
pub struct FetchedList {
    /// Where `servers.json` was found; fetch from here next time.
    pub url: String,
    pub list: ServerList,
    /// The key it is signed with (the base64 line of `minisign.pub`). Show
    /// it on first import and keep it to check later fetches.
    pub key: String,
}

fn err(m: impl Into<String>) -> ClientError {
    ClientError::List(m.into())
}

/// The base64 key line of a `minisign.pub` file (or the line itself).
pub fn key_line(text: &str) -> Option<String> {
    let line = text
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))?;
    PublicKey::from_base64(line).ok()?;
    Some(line.to_owned())
}

/// Checks `data` against a minisign signature made with `key`.
pub fn verify(data: &[u8], sig: &str, key: &str) -> Result<()> {
    let pk =
        PublicKey::from_base64(key).map_err(|_| err("the list's key is not a minisign key"))?;
    let sig = Signature::decode(sig).map_err(|_| err("the list's signature is unreadable"))?;
    pk.verify(data, &sig, false)
        .map_err(|_| err("the list's signature does not match its key"))
}

fn get(http: &reqwest::blocking::Client, url: &str, max: u64) -> Result<Option<Vec<u8>>> {
    let res = http.get(url).send()?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !res.status().is_success() {
        return Err(err(format!("{url} answered HTTP {}", res.status())));
    }
    let mut v = Vec::new();
    res.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return Err(ClientError::TooLarge(max));
    }
    Ok(Some(v))
}

/// Fetches a list from a pasted link (a repository page, a folder or the
/// `servers.json` link itself) and checks its signature.
///
/// With `pinned_key`, the list must be signed with that key. Without one
/// (first import), the key is read from `minisign.pub` beside the list and
/// returned in [`FetchedList::key`] for the user to confirm.
pub fn fetch_server_list(link: &str, pinned_key: Option<&str>) -> Result<FetchedList> {
    let http = build_http(tls::system_config()?)?;
    let urls = server_list::list_urls(link).map_err(|e| err(e.to_string()))?;
    let mut found = None;
    for url in urls {
        if let Some(data) = get(&http, &url, MAX_LIST_BYTES)? {
            found = Some((url, data));
            break;
        }
    }
    let (url, data) = found.ok_or_else(|| err("no servers.json found at that link"))?;
    let sig = get(&http, &server_list::sibling(&url, SIG_FILE), 4096)?
        .ok_or_else(|| err("the list is not signed (no servers.json.minisig)"))?;
    let sig = String::from_utf8(sig).map_err(|_| err("the list's signature is unreadable"))?;
    let key = match pinned_key {
        Some(k) => k.to_owned(),
        None => {
            let text = get(&http, &server_list::sibling(&url, KEY_FILE), 4096)?
                .ok_or_else(|| err("the list has no minisign.pub key"))?;
            key_line(&String::from_utf8_lossy(&text))
                .ok_or_else(|| err("the list's minisign.pub is not a minisign key"))?
        }
    };
    verify(&data, &sig, &key)?;
    let list = ServerList::parse(&data).map_err(|e| err(e.to_string()))?;
    Ok(FetchedList { url, list, key })
}
