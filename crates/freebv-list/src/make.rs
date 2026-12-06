//! `build` and `check`: ask each server for its info and write the list.

use std::collections::HashMap;
use std::path::Path;

use freebv_api::info::ServerInfo;
use freebv_api::server_list::{ListedServer, ServerList, FORMAT, KEY_FILE, LIST_FILE, SIG_FILE};
use serde::Deserialize;

use crate::Res;

/// `list.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListToml {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub homepage: String,
    /// Servers that stop answering stay listed this many days.
    #[serde(default = "default_drop")]
    pub drop_after_days: u32,
}

fn default_drop() -> u32 {
    7
}

/// `servers/<name>.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub address: String,
    /// Needed for a self-signed certificate: `freebv-srv fingerprint`.
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// What asking one server gave.
pub enum Answer {
    Info {
        address: String,
        fingerprint: String,
        publicly_trusted: bool,
        info: Box<ServerInfo>,
    },
    Failed(String),
}

fn norm_fp(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

/// Turns one answer into a list entry, or says why not.
pub fn listed(e: &Entry, a: &Answer, now: i64) -> Result<ListedServer, String> {
    let (address, fingerprint, publicly_trusted, info) = match a {
        Answer::Failed(m) => return Err(m.clone()),
        Answer::Info {
            address,
            fingerprint,
            publicly_trusted,
            info,
        } => (address, fingerprint, *publicly_trusted, info),
    };
    let fp = if e.fingerprint.is_empty() {
        if !publicly_trusted {
            return Err("self-signed certificate: add its fingerprint to the entry".into());
        }
        String::new()
    } else if norm_fp(&e.fingerprint) == norm_fp(fingerprint) {
        if publicly_trusted {
            String::new()
        } else {
            norm_fp(fingerprint)
        }
    } else {
        return Err(format!(
            "certificate fingerprint is {fingerprint}, not the one in the entry"
        ));
    };
    if !info.join_mode.is_public() {
        return Err("the server is private; only public servers are listed".into());
    }
    let s = ListedServer {
        address: address.clone(),
        fingerprint: fp,
        name: info.name.clone(),
        description: info.description.clone(),
        join_mode: info.join_mode,
        anonymous_read: info.anonymous_read,
        allowed_content: info.allowed_content,
        community_links: info.community_links.clone(),
        stats: info.stats,
        version: info.version.clone(),
        tags: e.tags.clone(),
        last_seen: now,
    };
    if s.is_valid() {
        Ok(s)
    } else {
        Err("the server's name, description, links or the entry's tags are not usable".into())
    }
}

/// Builds the list from the answers. Servers that did not answer stay with
/// their last known details for `drop_days`.
pub fn assemble(
    meta: &ListToml,
    results: &[(String, Entry, Answer)],
    previous: Option<&ServerList>,
    now: i64,
) -> (ServerList, Vec<String>) {
    let old: HashMap<&str, &ListedServer> = previous
        .map(|p| p.servers.iter().map(|s| (s.address.as_str(), s)).collect())
        .unwrap_or_default();
    let mut servers = Vec::new();
    let mut report = Vec::new();
    for (file, e, a) in results {
        match listed(e, a, now) {
            Ok(s) => {
                report.push(format!("ok      {file}: {}", s.name));
                servers.push(s);
            }
            Err(why) => {
                let addr = freebv_client::normalise_address(&e.address).unwrap_or_default();
                let keep = old
                    .get(addr.as_str())
                    .filter(|s| now - s.last_seen <= i64::from(meta.drop_after_days) * 86_400);
                match keep {
                    Some(s) => {
                        report.push(format!("kept    {file}: {why}"));
                        let mut s = (*s).clone();
                        s.tags.clone_from(&e.tags);
                        servers.push(s);
                    }
                    None => report.push(format!("dropped {file}: {why}")),
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    servers.retain(|s| seen.insert(s.address.to_ascii_lowercase()));
    servers.sort_by_key(|s| s.name.to_lowercase());
    let list = ServerList {
        format: FORMAT,
        name: meta.name.clone(),
        description: meta.description.clone(),
        homepage: meta.homepage.clone(),
        generated: now,
        servers,
    };
    (list, report)
}

fn read_entries(dir: &Path) -> Res<Vec<(String, Entry)>> {
    let sdir = dir.join("servers");
    let mut v = Vec::new();
    let rd = std::fs::read_dir(&sdir).map_err(|e| format!("{}: {e}", sdir.display()))?;
    for f in rd {
        let p = f.map_err(|e| e.to_string())?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{name}: {e}"))?;
        let e: Entry = toml::from_str(&text).map_err(|e| format!("{name}: {e}"))?;
        v.push((name, e));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

fn ask(e: &Entry) -> Answer {
    match freebv_client::probe(&e.address) {
        Ok(p) => Answer::Info {
            address: p.address,
            fingerprint: p.fingerprint,
            publicly_trusted: p.publicly_trusted,
            info: Box::new(p.info),
        },
        Err(err) => Answer::Failed(err.to_string()),
    }
}

/// Signs `data` with a secret key in minisign's text format.
/// The secret key as minisign reads it: an `untrusted comment:` line, then
/// the key. Secrets pasted without the comment line (or with Windows line
/// ends or extra blank lines) are accepted too.
fn key_box(secret_key: &str) -> Res<String> {
    let lines: Vec<&str> = secret_key
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    match lines.as_slice() {
        [c, k] if c.starts_with("untrusted comment:") => Ok(format!("{c}\n{k}\n")),
        [k] if !k.starts_with("untrusted comment:") => {
            Ok(format!("untrusted comment: minisign secret key\n{k}\n"))
        }
        _ => Err(
            "secret key: put the whole minisign.key file in FREEBV_LIST_KEY \
                  (its comment line and the key line)"
                .to_owned(),
        ),
    }
}

pub fn sign(data: &[u8], secret_key: &str, trusted: &str) -> Res<String> {
    let sk = minisign::SecretKeyBox::from_string(&key_box(secret_key)?)
        .and_then(|b| b.into_unencrypted_secret_key())
        .map_err(|e| format!("secret key: {e}"))?;
    let sig = minisign::sign(None, &sk, std::io::Cursor::new(data), Some(trusted), None)
        .map_err(|e| format!("signing: {e}"))?;
    Ok(sig.into_string())
}

pub fn run(dir: &Path, write: bool) -> Res {
    let meta: ListToml = toml::from_str(
        &std::fs::read_to_string(dir.join("list.toml")).map_err(|e| format!("list.toml: {e}"))?,
    )
    .map_err(|e| format!("list.toml: {e}"))?;
    let entries = read_entries(dir)?;
    // Ask up to 16 servers at a time.
    let mut results = Vec::with_capacity(entries.len());
    for chunk in entries.chunks(16) {
        let answers: Vec<Answer> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk.iter().map(|(_, e)| s.spawn(|| ask(e))).collect();
            hs.into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Answer::Failed("probe crashed".into()))
                })
                .collect()
        });
        for ((f, e), a) in chunk.iter().cloned().zip(answers) {
            results.push((f, e, a));
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if !write {
        let mut bad = 0;
        for (f, e, a) in &results {
            match listed(e, a, now) {
                Ok(s) => println!("ok      {f}: {}", s.name),
                Err(why) => {
                    bad += 1;
                    println!("FAILED  {f}: {why}");
                }
            }
        }
        return if bad == 0 {
            Ok(())
        } else {
            Err(format!("{bad} entries can't be listed"))
        };
    }
    let previous = std::fs::read(dir.join(LIST_FILE))
        .ok()
        .and_then(|d| ServerList::parse(&d).ok());
    let (list, report) = assemble(&meta, &results, previous.as_ref(), now);
    for line in &report {
        println!("{line}");
    }
    let mut json = serde_json::to_vec_pretty(&list).map_err(|e| e.to_string())?;
    json.push(b'\n');
    let key = match std::env::var("FREEBV_LIST_KEY") {
        Ok(k) if !k.trim().is_empty() => k,
        _ => std::fs::read_to_string(dir.join("minisign.key"))
            .map_err(|_| "no key: set FREEBV_LIST_KEY or put minisign.key here".to_owned())?,
    };
    let sig = sign(&json, &key, &format!("{} generated {now}", list.name))?;
    // Refuse to publish a list the published key can't check.
    if let Ok(pk) = std::fs::read_to_string(dir.join(KEY_FILE)) {
        let pk = freebv_client::key_line(&pk).ok_or("minisign.pub is not a minisign key")?;
        freebv_client::verify_list(&json, &sig, &pk)
            .map_err(|_| "the secret key does not belong to minisign.pub".to_owned())?;
    }
    std::fs::write(dir.join(LIST_FILE), &json).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(SIG_FILE), sig).map_err(|e| e.to_string())?;
    println!("wrote {} servers", list.servers.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use freebv_api::settings::JoinMode;

    fn info(mode: JoinMode) -> Box<ServerInfo> {
        let j = serde_json::json!({
            "name": "Repair Commons", "description": "", "version": "0.1.0",
            "api_version": 1, "join_mode": mode, "anonymous_read": true,
            "allowed_content": "everything", "rules": "", "community_links": [],
            "needs_setup": false
        });
        Box::new(serde_json::from_value(j).unwrap())
    }

    fn entry(addr: &str, fp: &str) -> Entry {
        Entry {
            address: addr.into(),
            fingerprint: fp.into(),
            tags: vec!["eu".into()],
        }
    }

    const FP: &str = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";

    fn up(addr: &str, trusted: bool, mode: JoinMode) -> Answer {
        Answer::Info {
            address: addr.into(),
            fingerprint: FP.into(),
            publicly_trusted: trusted,
            info: info(mode),
        }
    }

    #[test]
    fn entries_are_checked() {
        let a = "https://a.example:8443";
        assert!(listed(&entry(a, ""), &up(a, true, JoinMode::PublicOpen), 5).is_ok());
        let e = listed(&entry(a, ""), &up(a, false, JoinMode::PublicOpen), 5).unwrap_err();
        assert!(e.contains("fingerprint"), "{e}");
        let s = listed(
            &entry(a, &FP.to_lowercase()),
            &up(a, false, JoinMode::PublicOpen),
            5,
        )
        .unwrap();
        assert_eq!(s.fingerprint, FP);
        let e = listed(&entry(a, "CD:00"), &up(a, false, JoinMode::PublicOpen), 5).unwrap_err();
        assert!(e.contains("not the one"), "{e}");
        let e = listed(&entry(a, ""), &up(a, true, JoinMode::Private), 5).unwrap_err();
        assert!(e.contains("private"), "{e}");
    }

    #[test]
    fn down_servers_are_kept_for_a_while() {
        let meta = ListToml {
            name: "Test list".into(),
            description: String::new(),
            homepage: String::new(),
            drop_after_days: 7,
        };
        let a = "https://a.example:8443";
        let b = "https://b.example:8443";
        let first = vec![
            (
                "a.toml".into(),
                entry(a, ""),
                up(a, true, JoinMode::PublicOpen),
            ),
            (
                "b.toml".into(),
                entry(b, ""),
                up(b, true, JoinMode::PublicOpen),
            ),
        ];
        let (l1, _) = assemble(&meta, &first, None, 1000);
        assert_eq!(l1.servers.len(), 2);
        let later = |t: i64| {
            let r = vec![
                (
                    "a.toml".into(),
                    entry(a, ""),
                    up(a, true, JoinMode::PublicOpen),
                ),
                (
                    "b.toml".into(),
                    entry(b, ""),
                    Answer::Failed("timed out".into()),
                ),
            ];
            assemble(&meta, &r, Some(&l1), t)
        };
        let (l2, report) = later(1000 + 6 * 86_400);
        assert_eq!(l2.servers.len(), 2);
        assert!(report.iter().any(|l| l.starts_with("kept")));
        let (l3, report) = later(1000 + 8 * 86_400);
        assert_eq!(l3.servers.len(), 1);
        assert!(report.iter().any(|l| l.starts_with("dropped")));
    }

    #[test]
    fn signatures_round_trip() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let sk = kp.sk.to_box(None).unwrap().into_string();
        let pk = freebv_client::key_line(&kp.pk.to_box().unwrap().into_string()).unwrap();
        let sig = sign(b"{\"list\":1}", &sk, "test").unwrap();
        freebv_client::verify_list(b"{\"list\":1}", &sig, &pk).unwrap();
        assert!(freebv_client::verify_list(b"{\"list\":2}", &sig, &pk).is_err());
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other = freebv_client::key_line(&other.pk.to_box().unwrap().into_string()).unwrap();
        assert!(freebv_client::verify_list(b"{\"list\":1}", &sig, &other).is_err());
        // Pasted secrets: key line only, Windows line ends, stray blank lines.
        let key_only = sk.lines().nth(1).unwrap();
        for k in [key_only.to_owned(), sk.replace('\n', "\r\n\n")] {
            let sig = sign(b"x", &k, "test").unwrap();
            freebv_client::verify_list(b"x", &sig, &pk).unwrap();
        }
        assert!(sign(b"x", "untrusted comment: only", "test").is_err());
    }
}

#[cfg(test)]
mod template {
    #![allow(clippy::unwrap_used)]

    /// The list template in contrib/ stays readable by this tool.
    #[test]
    fn template_files_parse() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/server-list");
        let meta: super::ListToml =
            toml::from_str(&std::fs::read_to_string(dir.join("list.toml")).unwrap()).unwrap();
        assert!(!meta.name.is_empty());
        let e: super::Entry = toml::from_str(
            &std::fs::read_to_string(dir.join("servers/example.toml.sample")).unwrap(),
        )
        .unwrap();
        freebv_client::normalise_address(&e.address).unwrap();
    }
}
