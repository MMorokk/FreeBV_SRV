//! Reading what is inside uploaded files: part and net names from
//! boardviews, text from PDFs.
//!
//! Parsers run on files strangers upload, so they never run inside the
//! server process. The server starts its own binary again as
//! `freebv-srv extract <kind>` with the file on stdin. That child locks
//! itself down first (see [`crate::sandbox`]), parses, prints a JSON
//! [`Summary`] and exits. A crash, a hang or a memory blow-up only ends the
//! child; the server waits at most [`TIMEOUT`].

use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Longest a child may run.
pub const TIMEOUT: Duration = Duration::from_secs(60);
/// Largest file handed to a parser.
pub const MAX_INPUT: u64 = 256 << 20;
/// Largest reply read back.
const MAX_OUTPUT: usize = 16 << 20;
/// Most part or net names kept per board.
const MAX_NAMES: usize = 100_000;
/// Most characters of PDF text kept per file.
const MAX_TEXT: usize = 2 << 20;

/// What a file is parsed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Boardview,
    Pdf,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Boardview => "boardview",
            Kind::Pdf => "pdf",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "boardview" => Some(Kind::Boardview),
            "pdf" => Some(Kind::Pdf),
            _ => None,
        }
    }
}

/// What was found in a file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Boardview format name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    /// Part names (reference designators).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<String>,
    /// Part values and packages (`10uF`, `CD3217`), deduplicated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Net names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nets: Vec<String>,
    /// Text of a PDF.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    #[error("file too large to read")]
    TooLarge,
    #[error("took longer than {}s", TIMEOUT.as_secs())]
    Timeout,
    #[error("could not read the file: {0}")]
    Failed(String),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// Runs `exe extract <kind>` on `data` and returns what it found.
pub async fn run(
    exe: &Path,
    kind: Kind,
    ext: &str,
    data: Vec<u8>,
) -> Result<Summary, ExtractError> {
    if data.len() as u64 > MAX_INPUT {
        return Err(ExtractError::TooLarge);
    }
    let mut child = tokio::process::Command::new(exe)
        .arg("extract")
        .arg(kind.as_str())
        .arg(ext)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| ExtractError::Failed("no stdin".into()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExtractError::Failed("no stdout".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExtractError::Failed("no stderr".into()))?;
    let work = async {
        let feed = async move {
            // The child may exit early (bad file); a broken pipe is fine.
            let _ = stdin.write_all(&data).await;
            drop(stdin);
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let read_out = async {
            (&mut stdout)
                .take(MAX_OUTPUT as u64 + 1)
                .read_to_end(&mut out)
                .await
        };
        let read_err = async { (&mut stderr).take(4096).read_to_end(&mut err).await };
        let (_, o, _) = tokio::join!(feed, read_out, read_err);
        o?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, out, err))
    };
    let (status, out, err) = tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| ExtractError::Timeout)??;
    if out.len() > MAX_OUTPUT {
        return Err(ExtractError::Failed("reply too large".into()));
    }
    if !status.success() {
        let msg = String::from_utf8_lossy(&err);
        let msg = msg.lines().last().unwrap_or("").trim();
        return Err(ExtractError::Failed(if msg.is_empty() {
            format!("parser stopped ({status})")
        } else {
            msg.chars().take(300).collect()
        }));
    }
    serde_json::from_slice(&out).map_err(|e| ExtractError::Failed(format!("bad reply: {e}")))
}

/// The child side: `freebv-srv extract <kind> <ext>`. Reads the file from
/// stdin, locks itself down, parses and prints JSON. Returns the exit code.
pub fn child_main(kind: &str, ext: &str) -> i32 {
    if kind == "selftest" {
        return selftest();
    }
    let Some(kind) = Kind::parse(kind) else {
        eprintln!("unknown kind");
        return 2;
    };
    let mut data = Vec::new();
    if std::io::stdin()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut data)
        .is_err()
        || data.len() as u64 > MAX_INPUT
    {
        eprintln!("input too large or unreadable");
        return 2;
    }
    if let Err(e) = crate::sandbox::enter() {
        eprintln!("sandbox: {e}");
        return 3;
    }
    let res = match kind {
        Kind::Boardview => boardview(&data, ext),
        Kind::Pdf => pdf(&data),
    };
    match res {
        Ok(s) => {
            let mut out = std::io::stdout().lock();
            match serde_json::to_writer(&mut out, &s) {
                Ok(()) => {
                    let _ = out.flush();
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn boardview(data: &[u8], ext: &str) -> Result<Summary, String> {
    let ext = (!ext.is_empty()).then_some(ext);
    let l = freebv_formats::load_with(data, ext, &Default::default()).map_err(|e| e.to_string())?;
    let b = l.board;
    let mut values = std::collections::BTreeSet::new();
    for p in &b.parts {
        for v in [&p.value, &p.package].into_iter().flatten() {
            let v = v.trim();
            if !v.is_empty() && v.len() <= 64 && values.len() < MAX_NAMES {
                values.insert(v.to_owned());
            }
        }
    }
    let names = |it: &mut dyn Iterator<Item = &String>| -> Vec<String> {
        let mut v: Vec<String> = it
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(str::to_owned)
            .take(MAX_NAMES)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    Ok(Summary {
        format: format!("{:?}", l.format),
        parts: names(&mut b.parts.iter().map(|p| &p.name)),
        values: values.into_iter().collect(),
        nets: names(&mut b.nets.iter().map(|n| &n.name)),
        text: String::new(),
    })
}

fn pdf(data: &[u8]) -> Result<Summary, String> {
    let text = pdf_extract::extract_text_from_mem(data).map_err(|e| e.to_string())?;
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut text: String = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    Ok(Summary {
        text,
        ..Summary::default()
    })
}

/// `freebv-srv extract selftest`: locks down like a parser would, then
/// tries what a malicious file would, and prints what worked as JSON, then
/// `wrote` on a second line if it could write a file. Used by the sandbox
/// tests.
fn selftest() -> i32 {
    let applied = match crate::sandbox::enter() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("sandbox: {e}");
            return 3;
        }
    };
    let read_file = std::fs::read("/etc/hostname")
        .or_else(|_| std::fs::read("/etc/hosts"))
        .or_else(|_| std::fs::read("C:\\Windows\\win.ini"))
        .is_ok();
    let connect = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
        Duration::from_millis(300),
    )
    .map(|_| true)
    .unwrap_or_else(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
    let spawn = std::process::Command::new("true").status().is_ok()
        || std::process::Command::new("cmd").arg("/c").status().is_ok();
    println!(
        "{}",
        serde_json::json!({
            "limits": applied.limits,
            "filesystem": applied.filesystem,
            "network": applied.network,
            "read_file": read_file,
            "connect": connect,
            "spawn": spawn,
        })
    );
    // Writing goes last: under the file size limit a write may kill this
    // process (SIGXFSZ). The test checks that "wrote" never follows.
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let path = std::env::temp_dir().join(format!("freebv-sandbox-{}", std::process::id()));
    let wrote =
        std::fs::write(&path, b"x").is_ok() && std::fs::metadata(&path).is_ok_and(|m| m.len() > 0);
    let _ = std::fs::remove_file(&path);
    if wrote {
        println!("wrote");
    }
    0
}
