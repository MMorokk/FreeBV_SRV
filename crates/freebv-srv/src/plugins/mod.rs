//! Plugins on this server. See `freebv_api::plugin`.
//!
//! Admins upload signed `.fbvp` packages. Server plugins run in the FreeBV
//! plugin host (WASM, no WASI, no network) on three hooks: checking
//! uploads, reviewing submissions and adding search words. Each call gets
//! one item and a fresh instance with short limits; what a plugin keeps
//! goes in its own key-value store ([`store::DbKv`]). App plugins are only
//! stored and listed, for members' apps to install after their own consent.

pub mod routes;
pub mod store;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use freebv_api::plugin::PluginLogLine;
use freebv_plugin_host::server::wit::{IndexItem, Submission, Upload, Verdict};
use freebv_plugin_host::server::{Called, ServerPlugin};
use freebv_plugin_host::wit::Level;
use freebv_plugin_host::{Grants, Kind, Package, Permission};

use crate::db::{self, Db};

/// Faults in a row before a plugin is stopped until it is turned on again.
pub const MAX_FAULTS: u32 = 3;
/// Log lines kept per plugin.
const LOG_LINES: usize = 200;

struct Running {
    id: String,
    name: String,
    plugin: ServerPlugin,
}

#[derive(Default)]
struct Status {
    error: Option<String>,
    faults: u32,
    in_a_row: u32,
    log: VecDeque<PluginLogLine>,
}

/// The server plugins that are running, and what they reported.
#[derive(Default)]
pub struct Plugins {
    running: RwLock<Vec<Arc<Running>>>,
    status: Mutex<HashMap<String, Status>>,
}

fn level(l: Level) -> &'static str {
    match l {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warn",
        Level::Error => "error",
    }
}

/// The permissions a stored grant list names, limited to what the
/// manifest asks for.
pub fn grants(requested: &[Permission], granted: &[String]) -> Grants {
    Grants::new(
        granted
            .iter()
            .filter_map(|g| Permission::parse(g))
            .filter(|p| requested.contains(p))
            .collect(),
    )
}

impl Plugins {
    /// Loads every enabled server plugin again. Blocking: compiles WASM.
    pub fn reload(&self, db: &Db) {
        let rows = match db.conn().and_then(|c| store::list(&c)) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("reading plugins: {e}");
                return;
            }
        };
        let mut running = Vec::new();
        let mut errors = HashMap::new();
        for r in rows.into_iter().filter(|r| r.kind == "server") {
            if !r.enabled {
                continue;
            }
            match self.load(db, &r) {
                Ok(p) => running.push(Arc::new(p)),
                Err(e) => {
                    tracing::warn!("plugin {}: {e}", r.id);
                    errors.insert(r.id.clone(), e);
                }
            }
        }
        {
            let mut st = self.lock();
            st.retain(|id, _| running.iter().any(|p| &p.id == id) || errors.contains_key(id));
            for p in &running {
                let s = st.entry(p.id.clone()).or_default();
                s.error = None;
                s.in_a_row = 0;
            }
            for (id, e) in errors {
                st.entry(id).or_default().error = Some(e);
            }
        }
        *self.running.write().unwrap_or_else(|e| e.into_inner()) = running;
    }

    fn load(&self, db: &Db, r: &store::Row) -> Result<Running, String> {
        let bytes = db
            .conn()
            .and_then(|c| store::package(&c, &r.id))
            .map_err(|e| e.to_string())?
            .ok_or("package missing")?;
        let pkg = Package::read(&bytes).map_err(|e| e.to_string())?;
        pkg.verify(&r.key).map_err(|e| e.to_string())?;
        if pkg.manifest.kind != Kind::Server {
            return Err("not a server plugin".into());
        }
        let kv = Arc::new(store::DbKv {
            db: db.clone(),
            plugin: r.id.clone(),
        });
        let g = grants(&pkg.manifest.permissions, &r.granted);
        let plugin =
            ServerPlugin::load(&pkg.manifest, &pkg.wasm, g, Some(kv)).map_err(|e| e.to_string())?;
        Ok(Running {
            id: r.id.clone(),
            name: pkg.manifest.name.clone(),
            plugin,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Status>> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with(&self, hook: &str) -> Vec<Arc<Running>> {
        self.running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|p| p.plugin.handles(hook))
            .cloned()
            .collect()
    }

    /// Any running plugin implements `hook`.
    pub fn handles(&self, hook: &str) -> bool {
        !self.with(hook).is_empty()
    }

    /// Hooks a plugin runs now.
    pub fn hooks(&self, id: &str) -> Vec<String> {
        self.running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.plugin.hooks().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// `(error, faults)` for the admin list.
    pub fn status(&self, id: &str) -> (Option<String>, u32) {
        self.lock()
            .get(id)
            .map(|s| (s.error.clone(), s.faults))
            .unwrap_or_default()
    }

    pub fn log(&self, id: &str) -> Vec<PluginLogLine> {
        self.lock()
            .get(id)
            .map(|s| s.log.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Records a call's outcome; stops a plugin after [`MAX_FAULTS`] in a row.
    fn record<T>(
        &self,
        p: &Running,
        hook: &str,
        r: Result<Called<T>, freebv_plugin_host::Error>,
    ) -> Option<T> {
        let now = db::now();
        let mut st = self.lock();
        let s = st.entry(p.id.clone()).or_default();
        let push = |s: &mut Status, level: &str, message: String| {
            if s.log.len() == LOG_LINES {
                s.log.pop_front();
            }
            s.log.push_back(PluginLogLine {
                at: now,
                level: level.into(),
                message,
            });
        };
        match r {
            Ok(c) => {
                s.in_a_row = 0;
                for (l, m) in c.logs {
                    push(s, level(l), m);
                }
                Some(c.value)
            }
            Err(e) => {
                s.faults += 1;
                s.in_a_row += 1;
                push(s, "fault", format!("{hook}: {e}"));
                tracing::warn!("plugin {} {hook}: {e}", p.id);
                if s.in_a_row >= MAX_FAULTS {
                    s.error = Some(format!(
                        "stopped after {MAX_FAULTS} failures in a row; turn it off and on to retry"
                    ));
                    drop(st);
                    self.running
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|r| r.id != p.id);
                }
                None
            }
        }
    }

    /// Runs `upload.validate`. `Err` is the reason shown to the uploader.
    /// A plugin that fails refuses the file: a check that did not run
    /// must not let it through.
    pub fn validate_upload(&self, u: &Upload) -> Result<(), String> {
        for p in self.with("upload.validate") {
            match self.record(&p, "upload.validate", p.plugin.validate_upload(u.clone())) {
                Some(Verdict::Accept) => {}
                Some(Verdict::Reject(why)) => {
                    return Err(format!("{}: {}", p.name, clip(&why, 300)));
                }
                None => {
                    return Err(format!(
                        "{} could not check this file; try again later",
                        p.name
                    ))
                }
            }
        }
        Ok(())
    }

    /// Runs `submission.review`: `Err` refuses the submission; otherwise
    /// the notes plugins left, by plugin id. A plugin that fails leaves a
    /// note saying so, which keeps the submission for a person to review.
    pub fn review(&self, s: &Submission) -> Result<Vec<(String, String)>, String> {
        let mut notes = Vec::new();
        for p in self.with("submission.review") {
            match self.record(&p, "submission.review", p.plugin.review_submission(s)) {
                Some(r) => {
                    if let Verdict::Reject(why) = r.verdict {
                        return Err(format!("{}: {}", p.name, clip(&why, 300)));
                    }
                    if let Some(n) = r.note.filter(|n| !n.trim().is_empty()) {
                        notes.push((p.id.clone(), clip(&n, 1000)));
                    }
                }
                None => notes.push((p.id.clone(), "could not check this submission".into())),
            }
        }
        Ok(notes)
    }

    /// Runs `search.index`: extra words for a file. Failures add nothing.
    pub fn index_terms(&self, item: &IndexItem) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.with("search.index") {
            if let Some(t) = self.record(&p, "search.index", p.plugin.index_terms(item)) {
                out.extend(t);
            }
        }
        out
    }
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
