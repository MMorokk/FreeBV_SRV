//! An in-process server for API tests (no sockets, no TLS).

#![allow(clippy::unwrap_used, dead_code)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use freebv_srv::app::{router, AppState};
use freebv_srv::db::Db;
use freebv_srv::setup;
use freebv_srv::storage::Storage;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

pub struct T {
    pub app: Router,
    pub state: AppState,
    _dir: tempfile::TempDir,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

pub const PW: &str = "correct horse battery";

impl T {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::memory().unwrap();
        let store = Arc::new(object_store::memory::InMemory::new());
        // Spool in <dir>/tmp, so the data folder is <dir>.
        let storage = Storage::with_store(store, dir.path().join("tmp")).unwrap();
        let state = AppState::new(db, storage);
        Self {
            app: router(state.clone()),
            state,
            _dir: dir,
        }
    }

    /// Files on disk in `<data>/blobs`, like a fresh real server.
    pub fn on_disk() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::memory().unwrap();
        let cfg = freebv_srv::storage::StorageConfig::Local {
            path: dir.path().join("blobs"),
        };
        let storage = Storage::open(&cfg, dir.path().join("tmp")).unwrap();
        let state = AppState::with_storage(db, storage, dir.path().to_path_buf(), cfg, false);
        Self {
            app: router(state.clone()),
            state,
            _dir: dir,
        }
    }

    pub fn data_dir(&self) -> &std::path::Path {
        self._dir.path()
    }

    pub async fn send(&self, req: Request<Body>) -> Reply {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        Reply {
            status,
            headers,
            body,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"));
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        };
        self.send(req.unwrap()).await
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> Reply {
        self.call(Method::GET, path, token, None).await
    }

    /// Runs first-time setup and returns the admin's token.
    pub async fn setup_admin(&self) -> String {
        let tok = setup::ensure_token(&self.state.db.conn().unwrap())
            .unwrap()
            .unwrap();
        let r = self
            .call(
                Method::POST,
                "/setup",
                None,
                Some(json!({"setup_token": tok, "username": "admin", "password": PW})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        let token = r.json()["token"].as_str().unwrap().to_owned();
        self.enable_2fa(&token).await;
        token
    }

    /// Turns on two-factor sign-in for the token's user and returns the
    /// secret. The session counts as freshly checked.
    pub async fn enable_2fa(&self, token: &str) -> Vec<u8> {
        let r = self
            .call(
                Method::POST,
                "/me/two-factor/begin",
                Some(token),
                Some(json!({"password": PW})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        let secret = freebv_srv::totp::unbase32(r.json()["secret"].as_str().unwrap()).unwrap();
        let r = self
            .call(
                Method::POST,
                "/me/two-factor/enable",
                Some(token),
                Some(json!({"code": code(&secret, 0)})),
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.json());
        secret
    }

    /// Creates a user with `role` and returns (id, token).
    pub async fn user(&self, admin: &str, name: &str, role: &str) -> (String, String) {
        let r = self
            .call(
                Method::POST,
                "/admin/users",
                Some(admin),
                Some(json!({"username": name, "password": PW, "role": role})),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
        let id = r.json()["id"].as_str().unwrap().to_owned();
        (id, self.login(name).await)
    }

    pub async fn login(&self, name: &str) -> String {
        let r = self
            .call(
                Method::POST,
                "/auth/login",
                None,
                Some(json!({"username": name, "password": PW})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        r.json()["token"].as_str().unwrap().to_owned()
    }

    pub async fn put_blob(&self, token: Option<&str>, data: &[u8], private: bool) -> Reply {
        let h = blake3::hash(data).to_hex().to_string();
        self.put_blob_as(token, &h, data.to_vec(), private, &[])
            .await
    }

    pub async fn put_blob_as(
        &self,
        token: Option<&str>,
        hash: &str,
        body: Vec<u8>,
        private: bool,
        headers: &[(&str, &str)],
    ) -> Reply {
        let mut b = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/v1/blobs/{hash}?private={private}"));
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(Body::from(body)).unwrap()).await
    }
}

/// The authenticator code for now, shifted by `steps` of 30 seconds.
pub fn code(secret: &[u8], steps: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let step = (now / 30 + steps) as u64;
    format!("{:06}", freebv_srv::totp::code_at(secret, step))
}
