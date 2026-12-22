//! Limits on what a stolen session, a delegated admin or one busy client
//! can do.

#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use bytes::Bytes;
use common::{PW, T};
use freebv_api::device::{Device, DeviceFile, FileKind, Licence};
use freebv_api::BlobHash;
use serde_json::{json, Value};

/// Makes every session's two-factor check older than it may be.
fn age_checks(t: &T) {
    t.state
        .db
        .conn()
        .unwrap()
        .execute("UPDATE sessions SET mfa_at = mfa_at - 13 * 3600", [])
        .unwrap();
}

async fn invite(t: &T, tok: &str, body: Value) -> common::Reply {
    t.call(Method::POST, "/invites", Some(tok), Some(body))
        .await
}

async fn signup(t: &T, name: &str, invite: &str) -> common::Reply {
    let body = json!({"username": name, "password": PW, "invite": invite});
    t.call(Method::POST, "/auth/signup", None, Some(body)).await
}

async fn patch_user(t: &T, tok: &str, id: &str, body: Value) -> common::Reply {
    t.call(
        Method::PATCH,
        &format!("/admin/users/{id}"),
        Some(tok),
        Some(body),
    )
    .await
}

async fn put_role(t: &T, tok: &str, name: &str, perms: &[&str]) -> common::Reply {
    t.call(
        Method::PUT,
        &format!("/admin/roles/{name}"),
        Some(tok),
        Some(json!({"permissions": perms})),
    )
    .await
}

async fn set(t: &T, admin: &str, changes: Value) -> common::Reply {
    let mut s = t.get("/admin/settings", Some(admin)).await.json();
    for (k, v) in changes.as_object().unwrap() {
        s[k] = v.clone();
    }
    t.call(Method::PUT, "/admin/settings", Some(admin), Some(s))
        .await
}

fn user_id(t: &T, name: &str) -> String {
    t.state
        .db
        .conn()
        .unwrap()
        .query_row("SELECT id FROM users WHERE username = ?1", [name], |r| {
            r.get(0)
        })
        .unwrap()
}

/// A user whose role holds `perms`, with a fresh two-factor check.
async fn delegate(t: &T, admin: &str, name: &str, perms: &[&str]) -> String {
    let r = put_role(t, admin, name, perms).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let (_, tok) = t.user(admin, name, name).await;
    t.enable_2fa(&tok).await;
    tok
}

// ---- invites ---------------------------------------------------------------

#[tokio::test]
async fn invites_that_hand_out_admin_rights_need_a_recent_code() {
    let t = T::new();
    let admin = t.setup_admin().await;
    age_checks(&t);
    let r = invite(&t, &admin, json!({"role": "admin"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    assert_eq!(r.json()["code"], "two_factor_required");
    // Everyday invites don't.
    let r = invite(&t, &admin, json!({"role": "uploader"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
}

#[tokio::test]
async fn an_invite_gives_no_more_than_its_maker_still_holds() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (id, boss) = t.user(&admin, "boss2", "admin").await;
    t.enable_2fa(&boss).await;
    let r = invite(&t, &boss, json!({"role": "admin", "uses": 5})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let tok = r.json()["token"].as_str().unwrap().to_owned();
    assert_eq!(signup(&t, "first", &tok).await.status, StatusCode::CREATED);

    patch_user(&t, &admin, &id, json!({"role": "reader"})).await;
    let r = signup(&t, "second", &tok).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());

    patch_user(&t, &admin, &id, json!({"role": "admin"})).await;
    patch_user(&t, &admin, &id, json!({"suspended": true})).await;
    let r = signup(&t, "third", &tok).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
}

// ---- delegated admins ------------------------------------------------------

#[tokio::test]
async fn a_user_manager_cannot_reach_for_rights_they_lack() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let hr = delegate(&t, &admin, "hrm", &["content.read", "admin.users"]).await;
    let me = user_id(&t, "hrm");
    let root = user_id(&t, "admin");
    let r = patch_user(&t, &hr, &me, json!({"role": "admin"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "own role");
    let r = patch_user(&t, &hr, &root, json!({"password": "a new password"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "an admin's password");
    let r = patch_user(&t, &hr, &root, json!({"reset_two_factor": true})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "an admin's two-factor");
    let r = t
        .call(
            Method::POST,
            "/admin/users",
            Some(&hr),
            Some(json!({"username": "mole", "password": PW, "role": "admin"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "a new admin");

    // What the role is for still works.
    put_role(&t, &admin, "viewer", &["content.read"]).await;
    let r = t
        .call(
            Method::POST,
            "/admin/users",
            Some(&hr),
            Some(json!({"username": "tech", "password": PW, "role": "viewer"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let tech = user_id(&t, "tech");
    let r = patch_user(&t, &hr, &tech, json!({"password": "a new password"})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
}

#[tokio::test]
async fn a_role_manager_cannot_grant_rights_they_lack() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let rm = delegate(&t, &admin, "roler", &["content.read", "admin.roles"]).await;
    let r = put_role(&t, &rm, "roler", &["content.read", "admin.roles", "admin.users"]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    let r = put_role(&t, &rm, "viewer", &["content.read"]).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
}

#[tokio::test]
async fn a_settings_manager_cannot_make_everyone_an_admin() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let sm = delegate(&t, &admin, "tuner", &["content.read", "admin.settings"]).await;
    let r = set(&t, &sm, json!({"default_role": "admin"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    // Other settings can change while the default role stays.
    let r = set(&t, &sm, json!({"name": "Bench"})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
}

// ---- upload space ----------------------------------------------------------

fn put(tok: &str, hash: &str, query: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/blobs/{hash}?{query}"))
        .header("authorization", format!("Bearer {tok}"))
        .body(body)
        .unwrap()
}

#[tokio::test]
async fn uploads_at_the_same_time_share_the_private_space() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let r = set(&t, &admin, json!({"private_files_quota": 1000})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());

    // The first upload has passed the first look at the space and waits
    // for its last bytes...
    let a = vec![1u8; 700];
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
    let body = Body::from_stream(futures::stream::unfold(rx, |mut rx| async {
        rx.recv()
            .await
            .map(|b| (Ok::<_, std::io::Error>(b), rx))
    }));
    tx.send(Bytes::copy_from_slice(&a[..100])).unwrap();
    let req = put(&up, &BlobHash::of(&a).to_string(), "private=true", body);
    let app = t.app.clone();
    let first = tokio::spawn(async move { tower::ServiceExt::oneshot(app, req).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // ...while the second takes most of it.
    let r = t.put_blob(Some(&up), &[2u8; 700], true).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    tx.send(Bytes::copy_from_slice(&a[100..])).unwrap();
    drop(tx);
    assert_eq!(
        first.await.unwrap().status(),
        StatusCode::INSUFFICIENT_STORAGE
    );
}

#[tokio::test]
async fn an_upload_stops_as_soon_as_the_space_is_used_up() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    set(&t, &admin, json!({"private_files_quota": 1000})).await;
    // No size given, and it never ends.
    let body = Body::from_stream(futures::stream::unfold(0u32, |n| async move {
        if n >= 100 {
            std::future::pending::<()>().await;
        }
        Some((Ok::<_, std::io::Error>(Bytes::from(vec![0u8; 100])), n + 1))
    }));
    let req = put(
        &up,
        &BlobHash::of(b"whatever").to_string(),
        "private=true",
        body,
    );
    let r = tokio::time::timeout(Duration::from_secs(5), t.send(req))
        .await
        .expect("stopped early");
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.json());
}

#[tokio::test]
async fn files_of_private_devices_count_as_private_however_they_came() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    set(&t, &admin, json!({"private_files_quota": 1000})).await;
    let data = vec![3u8; 5000];
    let r = t.put_blob(Some(&up), &data, false).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let mut d = Device::new("Bench board");
    d.files.push(DeviceFile {
        blob: BlobHash::of(&data),
        name: "a.brd".into(),
        size: 1,
        kind: FileKind::Boardview,
        licence: Licence::OwnWork,
        label: String::new(),
    });
    let save = |v: &str| json!({"device": d, "visibility": v});
    let r = t
        .call(Method::POST, "/devices", Some(&up), Some(save("private")))
        .await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.json());
    let r = t
        .call(Method::POST, "/devices", Some(&up), Some(save("public")))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let r = t
        .call(
            Method::PUT,
            &format!("/devices/{}", d.id),
            Some(&up),
            Some(save("private")),
        )
        .await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.json());
}
