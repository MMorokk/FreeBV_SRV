//! `freebv-list`: builds, signs and checks FreeBV server lists.
//!
//! A list repository holds `list.toml` (the list's name and description),
//! one `servers/<name>.toml` per server, and the files this tool writes:
//! `servers.json`, `servers.json.minisig` and `minisign.pub`. See
//! `docs/server-lists.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod make;

fn usage() -> ExitCode {
    eprintln!(
        "freebv-list: build and sign FreeBV server lists

Usage:
  freebv-list keygen [DIR]          write DIR/minisign.pub and DIR/minisign.key
  freebv-list build [DIR]           ask every server in DIR/servers/ for its info,
                                    write DIR/servers.json and sign it with the
                                    key in $FREEBV_LIST_KEY (or DIR/minisign.key)
  freebv-list check [DIR]           check entries without writing (for pull requests)
  freebv-list verify [DIR]          check DIR/servers.json against DIR/minisign.pub

DIR defaults to the current folder."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(args.get(1).map_or(".", String::as_str));
    let res = match args.first().map(String::as_str) {
        Some("keygen") => keygen(&dir),
        Some("build") => make::run(&dir, true),
        Some("check") => make::run(&dir, false),
        Some("verify") => verify(&dir),
        _ => return usage(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

type Res<T = ()> = Result<T, String>;

fn keygen(dir: &Path) -> Res {
    let key = dir.join("minisign.key");
    if key.exists() {
        return Err(format!("{} exists; not overwriting it", key.display()));
    }
    let kp = minisign::KeyPair::generate_unencrypted_keypair().map_err(|e| e.to_string())?;
    let pk = kp.pk.to_box().map_err(|e| e.to_string())?.into_string();
    let sk = kp
        .sk
        .to_box(Some("FreeBV server list secret key"))
        .map_err(|e| e.to_string())?
        .into_string();
    std::fs::write(dir.join("minisign.pub"), pk).map_err(|e| e.to_string())?;
    std::fs::write(&key, sk).map_err(|e| e.to_string())?;
    println!(
        "Wrote minisign.pub (commit it) and minisign.key.\n\
         Put the contents of minisign.key in the repository secret FREEBV_LIST_KEY,\n\
         then delete the file. Never commit it."
    );
    Ok(())
}

fn verify(dir: &Path) -> Res {
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"));
    let data = read(freebv_api::server_list::LIST_FILE)?;
    let sig = String::from_utf8(read(freebv_api::server_list::SIG_FILE)?)
        .map_err(|_| "signature is not text".to_owned())?;
    let key = freebv_client::key_line(&String::from_utf8_lossy(&read(
        freebv_api::server_list::KEY_FILE,
    )?))
    .ok_or("minisign.pub is not a minisign key")?;
    freebv_client::verify_list(&data, &sig, &key).map_err(|e| e.to_string())?;
    let list = freebv_api::server_list::ServerList::parse(&data).map_err(|e| e.to_string())?;
    println!("OK: {} ({} servers)", list.name, list.servers.len());
    Ok(())
}
