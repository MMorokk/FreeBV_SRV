//! Plugin routes: admin management, and package downloads for members.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use freebv_api::info::PluginRef;
use freebv_api::perm::builtin;
use freebv_api::plugin::{PluginInfo, PluginLogLine, PluginUpdate, PluginUpload, MAX_PACKAGE};
use freebv_api::ErrorCode;
use freebv_plugin_host::package::sha256_hex;
use freebv_plugin_host::registry::version_key;
use freebv_plugin_host::{Kind, Manifest, Package, Permission};
use rusqlite::Connection;

use super::store::{self, Row};
use crate::app::{AppState, User};
use crate::db::{self, DbError};
use crate::error::{AppError, AppResult};

fn manifest(r: &Row) -> Result<Manifest, DbError> {
    Manifest::parse(&r.manifest).map_err(|e| DbError::Corrupt(e.to_string()))
}

fn info(st: &AppState, r: Row) -> Result<PluginInfo, DbError> {
    let m = manifest(&r)?;
    let (error, faults) = st.plugins.status(&r.id);
    Ok(PluginInfo {
        name: m.name,
        version: m.version,
        kind: r.kind.clone(),
        publisher: m.publisher,
        source: m.source.unwrap_or_default(),
        description: m.description,
        sha256: r.sha256,
        key: r.key,
        requested: m.permissions.iter().map(Permission::to_string).collect(),
        granted: r.granted,
        required: r.required,
        enabled: r.enabled,
        hooks: st.plugins.hooks(&r.id),
        error: if r.enabled { error } else { None },
        faults,
        installed_at: r.installed_at,
        updated_at: r.updated_at,
        id: r.id,
    })
}

/// What `/info` lists: every enabled plugin, app plugins with what they
/// ask for and server plugins with what they were granted.
pub fn refs(c: &Connection) -> Result<Vec<PluginRef>, DbError> {
    let mut out = Vec::new();
    for r in store::list(c)?.into_iter().filter(|r| r.enabled) {
        let m = manifest(&r)?;
        let permissions = if r.kind == "server" {
            r.granted.clone()
        } else {
            m.permissions.iter().map(Permission::to_string).collect()
        };
        out.push(PluginRef {
            id: r.id,
            version: m.version,
            hash: r.sha256,
            required: r.required,
            name: m.name,
            kind: r.kind,
            key: r.key,
            source: m.source.unwrap_or_default(),
            permissions,
        });
    }
    Ok(out)
}

async fn reload(st: &AppState) {
    let st = st.clone();
    let _ = tokio::task::spawn_blocking(move || st.plugins.reload(&st.db)).await;
}

/// `GET /admin/plugins`.
pub async fn list(State(st): State<AppState>, u: User) -> AppResult<Json<Vec<PluginInfo>>> {
    u.require_admin(&st, builtin::MANAGE_PLUGINS).await?;
    let rows = st.db.run(|c| store::list(c)).await?;
    let v = rows
        .into_iter()
        .map(|r| info(&st, r))
        .collect::<Result<_, _>>()?;
    Ok(Json(v))
}

fn conflict(m: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::Conflict, m)
}

/// `POST /admin/plugins?required=&new_key=`: installs or updates from a
/// signed `.fbvp` (the body). A first install grants a server plugin what
/// its manifest asks for (the admin saw that list before uploading); an
/// update keeps the earlier grants, so new permissions wait for the admin.
pub async fn install(
    State(st): State<AppState>,
    u: User,
    Query(q): Query<PluginUpload>,
    body: Bytes,
) -> AppResult<(StatusCode, Json<PluginInfo>)> {
    u.require_admin(&st, builtin::MANAGE_PLUGINS).await?;
    if body.len() > MAX_PACKAGE {
        return Err(AppError::new(
            ErrorCode::PayloadTooLarge,
            format!("packages are at most {} MiB", MAX_PACKAGE >> 20),
        ));
    }
    let bytes = body.to_vec();
    let checked = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let pkg = Package::read(&bytes).map_err(|e| e.to_string())?;
        let key = pkg
            .public_key
            .clone()
            .ok_or("the package has no signing key (plugin.pub)")?;
        pkg.verify(&key).map_err(|e| e.to_string())?;
        // Compile it once now, so a broken server plugin is refused here.
        if pkg.manifest.kind == Kind::Server {
            freebv_plugin_host::compile(&pkg.wasm).map_err(|e| e.to_string())?;
        }
        Ok((pkg, key, sha256_hex(&bytes), bytes))
    })
    .await
    .map_err(|_| AppError::internal())?;
    let (pkg, key, sha256, bytes) = checked.map_err(AppError::bad)?;
    let m = pkg.manifest;
    let server = m.kind == Kind::Server;
    if q.required && server {
        return Err(AppError::bad("only app plugins can be required"));
    }
    if q.required && m.source.is_none() {
        return Err(AppError::bad(
            "a required plugin must have public source (source in plugin.toml)",
        ));
    }
    let uid = u.id().to_owned();
    let new_key = q.new_key;
    let required = q.required;
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let old = store::get(&tx, &m.id)?;
            let now = db::now();
            let mut row = Row {
                id: m.id.clone(),
                kind: m.kind.as_str().to_owned(),
                manifest: pkg.manifest_text.clone(),
                sha256: sha256.clone(),
                key: key.clone(),
                granted: if server {
                    m.permissions.iter().map(Permission::to_string).collect()
                } else {
                    Vec::new()
                },
                required,
                enabled: true,
                installed_at: now,
                updated_at: now,
            };
            let action = match &old {
                None => "plugin.install",
                Some(o) => {
                    if o.kind != row.kind {
                        return Ok(Err(conflict("a plugin with this id but another kind is installed")));
                    }
                    if o.key != key && !new_key {
                        return Ok(Err(conflict(
                            "signed with a different key than the installed version; confirm the new key to replace it",
                        )));
                    }
                    let om = manifest(o)?;
                    let (a, b) = (version_key(&m.version), version_key(&om.version));
                    if a < b {
                        return Ok(Err(conflict(format!(
                            "older than the installed version {}",
                            om.version
                        ))));
                    }
                    if a == b && o.sha256 != sha256 {
                        return Ok(Err(conflict(
                            "same version as installed but different contents; raise the version",
                        )));
                    }
                    row.installed_at = o.installed_at;
                    row.enabled = o.enabled;
                    row.required = required || o.required;
                    if server {
                        // Keep what was granted; new asks wait for the admin.
                        row.granted = o
                            .granted
                            .iter()
                            .filter(|g| row.granted.contains(g))
                            .cloned()
                            .collect();
                    }
                    "plugin.update"
                }
            };
            store::put(&tx, &row, &bytes)?;
            db::audit(&tx, Some(&uid), action, &row.id, &format!("{} {}", m.version, sha256))?;
            tx.commit()?;
            Ok(Ok(row))
        })
        .await??;
    reload(&st).await;
    let status = StatusCode::CREATED;
    Ok((status, Json(info(&st, saved)?)))
}

/// `PATCH /admin/plugins/{id}`.
pub async fn update(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(req): Json<PluginUpdate>,
) -> AppResult<Json<PluginInfo>> {
    u.require_admin(&st, builtin::MANAGE_PLUGINS).await?;
    let uid = u.id().to_owned();
    let saved = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let Some(mut r) = store::get(&tx, &id)? else {
                return Ok(Err(AppError::not_found()));
            };
            let m = manifest(&r)?;
            let server = r.kind == "server";
            if let Some(g) = req.granted {
                if !server {
                    return Ok(Err(AppError::bad(
                        "app plugins are granted permissions by each person in the app",
                    )));
                }
                let asked: Vec<String> = m.permissions.iter().map(Permission::to_string).collect();
                if let Some(x) = g.iter().find(|p| !asked.contains(p)) {
                    return Ok(Err(AppError::bad(format!("{} does not ask for {x}", m.id))));
                }
                r.granted = g;
            }
            if let Some(req_) = req.required {
                if req_ && (server || m.source.is_none()) {
                    return Ok(Err(AppError::bad(
                        "only app plugins with public source can be required",
                    )));
                }
                r.required = req_;
            }
            if let Some(e) = req.enabled {
                r.enabled = e;
            }
            r.updated_at = db::now();
            store::set_flags(&tx, &r)?;
            let detail = format!(
                "enabled={} required={} granted={}",
                r.enabled,
                r.required,
                r.granted.join(",")
            );
            db::audit(&tx, Some(&uid), "plugin.change", &r.id, &detail)?;
            tx.commit()?;
            Ok(Ok(r))
        })
        .await??;
    reload(&st).await;
    Ok(Json(info(&st, saved)?))
}

/// `DELETE /admin/plugins/{id}`: removes it and everything it kept.
pub async fn remove(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    u.require_admin(&st, builtin::MANAGE_PLUGINS).await?;
    let uid = u.id().to_owned();
    let gone = st
        .db
        .run(move |c| {
            let tx = c.transaction()?;
            let gone = store::delete(&tx, &id)?;
            if gone {
                db::audit(&tx, Some(&uid), "plugin.remove", &id, "")?;
            }
            tx.commit()?;
            Ok(gone)
        })
        .await?;
    if !gone {
        return Err(AppError::not_found());
    }
    reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /admin/plugins/{id}/log`: what a server plugin logged since start.
pub async fn log(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<Json<Vec<PluginLogLine>>> {
    u.require_admin(&st, builtin::MANAGE_PLUGINS).await?;
    Ok(Json(st.plugins.log(&id)))
}

/// `GET /plugins/{id}/package`: an enabled app plugin's `.fbvp`, for the
/// app to check against `/info` and show its consent screen. Public, like
/// `/info`, so people can see what a server requires before joining.
pub async fn package(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let bytes = st
        .db
        .run(move |c| {
            Ok(match store::get(c, &id)? {
                Some(r) if r.enabled && r.kind != "server" => store::package(c, &id)?,
                _ => None,
            })
        })
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes))
}
