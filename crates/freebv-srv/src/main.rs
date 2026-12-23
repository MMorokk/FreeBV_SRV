#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use freebv_srv::app::{router, AppState};
use freebv_srv::config::Config;
use freebv_srv::db::{self, Db};
use freebv_srv::storage::Storage;
use freebv_srv::{jobs, setup, tls};

#[derive(Parser)]
#[command(
    version,
    about = "FreeBV server: your own library of boardviews, schematics and repair notes"
)]
struct Cli {
    /// Configuration file. Missing means defaults.
    #[arg(short, long, env = "FREEBV_CONFIG", default_value = "freebv-srv.toml")]
    config: PathBuf,
    /// Overrides `data_dir` from the config file.
    #[arg(long, env = "FREEBV_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Overrides `listen` from the config file, such as 0.0.0.0:8443.
    #[arg(long, env = "FREEBV_LISTEN")]
    listen: Option<std::net::SocketAddr>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (the default).
    Serve,
    /// Print a new one-time setup token, if the server has no users yet.
    SetupToken,
    /// Show the TLS certificate fingerprint FreeBV will ask you to confirm.
    Fingerprint,
    /// Turn off two-factor sign-in for a user who lost their authenticator,
    /// for example the only admin. Signs them out everywhere.
    ResetTwoFactor { username: String },
    /// Internal: the sandboxed parser the server starts for each file.
    #[command(hide = true)]
    Extract {
        kind: String,
        #[arg(default_value = "")]
        ext: String,
    },
}

fn main() -> std::process::ExitCode {
    // The parser child: nothing else (no config, no logging) before it is
    // locked down.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("extract") {
        let kind = args.next().unwrap_or_default();
        let ext = args.next().unwrap_or_default();
        let code = freebv_srv::extract::child_main(&kind, &ext);
        return std::process::ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,hyper=warn,rustls=warn".into()),
        )
        .init();
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

type Res = Result<(), Box<dyn std::error::Error>>;

fn run() -> Res {
    let cli = Cli::parse();
    let mut cfg = Config::load(&cli.config)?;
    if let Some(d) = cli.data_dir {
        cfg.data_dir = d;
    }
    if let Some(l) = cli.listen {
        cfg.listen = l;
    }
    freebv_srv::config::make_data_dir(&cfg.data_dir)?;
    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => tokio::runtime::Runtime::new()?.block_on(serve(cfg)),
        Cmd::SetupToken => {
            let db = Db::open(&cfg.db_path())?;
            let c = db.conn()?;
            match setup::ensure_token(&c)? {
                Some(t) => println!("{t}"),
                None => println!("setup is done: this server already has users"),
            }
            Ok(())
        }
        Cmd::ResetTwoFactor { username } => {
            let db = Db::open(&cfg.db_path())?;
            let c = db.conn()?;
            let Some(u) = db::user_by_name(&c, &username)? else {
                return Err(format!("no user called {username}").into());
            };
            db::set_totp(&c, &u.id, None, false)?;
            db::delete_user_sessions(&c, &u.id)?;
            db::audit(&c, None, "cli.reset_two_factor", &u.id, &username)?;
            println!(
                "two-factor sign-in is off for {username}; they can sign in with their password"
            );
            Ok(())
        }
        Cmd::Extract { .. } => Err("extract must be the first argument".into()),
        Cmd::Fingerprint => {
            let t = tls::load(&cfg.tls, &cfg.data_dir)?;
            if t.acme.is_some() {
                println!("this server uses a Let's Encrypt certificate; FreeBV checks it like a browser does, no fingerprint needed");
            } else {
                println!("{}", t.fingerprint);
            }
            Ok(())
        }
    }
}

async fn serve(cfg: Config) -> Res {
    let db = Db::open(&cfg.db_path())?;
    // A place chosen in the app (by moving the files there) wins over the
    // config file.
    let saved = freebv_srv::storage_move::saved(&*db.conn()?)?;
    let chosen_in_app = saved.is_some();
    if chosen_in_app && cfg.storage.is_some() {
        tracing::warn!("[storage] in the config file is ignored: the files were moved in the app");
    }
    let storage_cfg = saved.unwrap_or_else(|| cfg.storage());
    let storage = Storage::open(&storage_cfg, cfg.tmp_dir())?;
    let mut tls = tls::load(&cfg.tls, &cfg.data_dir)?;
    if let Some(acme) = tls.acme.take() {
        tracing::info!(
            "Let's Encrypt: getting a certificate for {}; this server must be reachable on port 443 under that name",
            cfg.tls.acme.as_ref().map(|a| a.domains.join(", ")).unwrap_or_default()
        );
        tokio::spawn(tls::run_acme(acme, |_| {}));
    }
    {
        let c = db.conn()?;
        db::audit(&c, None, "server.start", env!("CARGO_PKG_VERSION"), "")?;
        if let Some(token) = setup::ensure_token(&c)? {
            println!();
            println!("  This server has no admin yet. In FreeBV choose Servers > Add,");
            println!("  enter this server's address and this one-time setup token:");
            println!();
            println!("      {token}");
            println!();
        }
    }
    let state = AppState::with_storage(
        db.clone(),
        storage.clone(),
        cfg.data_dir.clone(),
        storage_cfg,
        chosen_in_app,
    );
    {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.load_plugins()).await?;
    }
    tokio::spawn(compressor(state.clone()));
    match std::env::current_exe() {
        Ok(exe) => state.set_extractor(Some(exe)),
        Err(e) => tracing::warn!("files won't be searchable: can't find this program ({e})"),
    }
    tokio::spawn(jobs::indexer(state.clone()));
    tokio::spawn(housekeeping(state.clone()));
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!("listening on https://{}", cfg.listen);
    let _lan = if cfg.lan_discovery {
        let name = state
            .db
            .run(|c| freebv_srv::db::settings(c))
            .await
            .map(|s| s.name)
            .unwrap_or_default();
        freebv_srv::lan::announce(&name, cfg.listen)
    } else {
        None
    };
    if !tls.fingerprint.is_empty() {
        tracing::info!(
            "certificate SHA-256 {}{}",
            tls.fingerprint,
            if tls.self_signed {
                " (self-signed)"
            } else {
                ""
            }
        );
    }
    let shutdown = async {
        stop_signal().await;
        tracing::info!("shutting down");
    };
    let limits = freebv_srv::serve::Limits {
        per_address: cfg.connections_per_address,
        ..Default::default()
    };
    freebv_srv::serve::serve_with(listener, tls.config, router(state), limits, shutdown).await?;
    Ok(())
}

/// Waits for Ctrl+C, or for SIGTERM, which is how Docker and systemd ask a
/// program to stop.
async fn stop_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                () = ctrl_c => {}
                _ = term.recv() => {}
            },
            Err(e) => {
                tracing::warn!("can't listen for SIGTERM: {e}");
                ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}

/// Hourly chores: removes rejected submissions the server no longer keeps,
/// then files nothing uses anymore.
async fn housekeeping(state: AppState) {
    loop {
        match freebv_srv::submissions::housekeeping(&state).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("removed {n} old rejected submissions and idle guests"),
            Err(e) => tracing::warn!("housekeeping: {e}"),
        }
        match freebv_srv::cleanup::run(&state.db, &state.storage).await {
            Ok(c) if c.files > 0 || c.references > 0 => tracing::info!(
                "cleanup: released {} unused uploads, deleted {} files ({} bytes)",
                c.references,
                c.files,
                c.bytes
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("cleanup: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Compresses new blobs in the background, one batch at a time.
async fn compressor(state: AppState) {
    loop {
        match jobs::compress_pending(&state.db, &state.storage, 16).await {
            Ok(0) => {
                let _ =
                    tokio::time::timeout(Duration::from_secs(300), state.compress_wake.notified())
                        .await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("compressor: {e}");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}
