//! The permission matrix: every endpoint tried by every built-in role, a
//! custom role with no permissions, and nobody at all. Anything not
//! expressly allowed must be refused.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use serde_json::{json, Value};

struct Case {
    method: Method,
    path: &'static str,
    body: Option<fn() -> Value>,
    /// Roles allowed. "anon" is no token.
    allowed: &'static [&'static str],
}

const ALL: &[&str] = &["admin", "moderator", "uploader", "reader", "nothing"];

fn cases() -> Vec<Case> {
    use Method as M;
    vec![
        Case {
            method: M::GET,
            path: "/info",
            body: None,
            allowed: &[
                "anon",
                "admin",
                "moderator",
                "uploader",
                "reader",
                "nothing",
            ],
        },
        Case {
            method: M::GET,
            path: "/me",
            body: None,
            allowed: ALL,
        },
        Case {
            method: M::POST,
            path: "/blobs/missing",
            body: Some(|| json!({"hashes": []})),
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::GET,
            path: "/devices",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::POST,
            path: "/devices",
            body: Some(|| {
                serde_json::to_value(freebv_api::device::SaveDevice {
                    device: freebv_api::device::Device::new("matrix"),
                    visibility: freebv_api::device::Visibility::Public,
                })
                .unwrap()
            }),
            allowed: &["admin", "moderator", "uploader"],
        },
        Case {
            method: M::GET,
            path: "/groups",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::POST,
            path: "/groups",
            body: Some(|| json!({"name": "matrix"})),
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::GET,
            path: "/search?q=matrix",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::GET,
            path: "/search/notes?q=matrix",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::GET,
            path: "/sync?since=0",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::POST,
            path: "/sync",
            body: Some(|| json!({"items": []})),
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::GET,
            path: "/submissions",
            body: None,
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::POST,
            path: "/submissions",
            body: Some(|| {
                serde_json::to_value(freebv_api::submission::SubmitRequest {
                    target: None,
                    device: freebv_api::device::Device::new("matrix"),
                    records: Vec::new(),
                    message: String::new(),
                })
                .unwrap()
            }),
            allowed: &["admin", "moderator", "uploader", "reader"],
        },
        Case {
            method: M::POST,
            path: "/submissions/01ARZ3NDEKTSV4RRFFQ69G5FAV/review",
            body: Some(|| json!({"action": "approve"})),
            allowed: &["admin", "moderator"],
        },
        Case {
            method: M::GET,
            path: "/moderation/blocked",
            body: None,
            allowed: &["admin", "moderator"],
        },
        Case {
            method: M::POST,
            path: "/moderation/blocked",
            body: Some(|| json!({"hash": freebv_api::BlobHash::of(b"matrix"), "reason": "matrix"})),
            allowed: &["admin", "moderator"],
        },
        Case {
            method: M::GET,
            path: "/admin/settings",
            body: None,
            allowed: &["admin"],
        },
        Case {
            method: M::PUT,
            path: "/admin/settings",
            body: Some(|| json!({})),
            allowed: &["admin"],
        },
        Case {
            method: M::GET,
            path: "/admin/roles",
            body: None,
            allowed: &["admin"],
        },
        Case {
            method: M::PUT,
            path: "/admin/roles/matrix_role",
            body: Some(|| json!({"permissions": []})),
            allowed: &["admin"],
        },
        Case {
            method: M::GET,
            path: "/admin/users",
            body: None,
            allowed: &["admin", "moderator"],
        },
        Case {
            method: M::POST,
            path: "/admin/users",
            body: Some(
                || json!({"username": format!("u{}", rand_suffix()), "password": "long enough password"}),
            ),
            allowed: &["admin"],
        },
        Case {
            method: M::GET,
            path: "/admin/audit",
            body: None,
            allowed: &["admin"],
        },
    ]
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

#[tokio::test]
async fn every_endpoint_by_every_role() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let r = t
        .call(
            Method::PUT,
            "/admin/roles/nothing",
            Some(&admin),
            Some(json!({"permissions": []})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let mut tokens = vec![("admin", Some(admin.clone())), ("anon", None)];
    for role in ["moderator", "uploader", "reader", "nothing"] {
        let (_, tok) = t.user(&admin, &format!("m_{role}"), role).await;
        tokens.push((role, Some(tok)));
    }
    let mut failures = Vec::new();
    for c in cases() {
        for (role, tok) in &tokens {
            let r = t
                .call(
                    c.method.clone(),
                    c.path,
                    tok.as_deref(),
                    c.body.map(|f| f()),
                )
                .await;
            let allowed = c.allowed.contains(role);
            let refused = matches!(r.status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
            if allowed == refused {
                failures.push(format!("{} {} as {role}: {}", c.method, c.path, r.status));
            }
        }
    }
    // Uploads: public needs content.upload, private needs private.files.
    for (role, tok) in &tokens {
        for (private, allowed) in [
            (false, ["admin", "moderator", "uploader"]),
            (true, ["admin", "moderator", "uploader"]),
        ] {
            let r = t
                .put_blob(
                    tok.as_deref(),
                    format!("{role}{private}").as_bytes(),
                    private,
                )
                .await;
            let ok = r.status.is_success();
            if ok != allowed.contains(role) {
                failures.push(format!(
                    "PUT blob private={private} as {role}: {}",
                    r.status
                ));
            }
        }
    }
    // Staged uploads (for submissions) need content.submit.
    for (role, tok) in &tokens {
        let data = format!("{role} staged");
        let h = blake3::hash(data.as_bytes()).to_hex().to_string();
        let mut b = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/v1/blobs/{h}?staged=true"));
        if let Some(t) = tok {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let r = t
            .send(b.body(axum::body::Body::from(data.into_bytes())).unwrap())
            .await;
        let allowed = ["admin", "moderator", "uploader", "reader"].contains(role);
        if r.status.is_success() != allowed {
            failures.push(format!("PUT staged blob as {role}: {}", r.status));
        }
    }
    assert!(
        failures.is_empty(),
        "permission matrix failures:\n{}",
        failures.join("\n")
    );
}
