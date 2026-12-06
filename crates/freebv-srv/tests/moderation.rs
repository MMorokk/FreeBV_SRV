//! Blocking files, server stats and the request limit.

#![allow(clippy::unwrap_used)]

mod common;

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use common::T;
use freebv_api::device::{
    Device, DeviceFile, DeviceInfo, FileKind, Licence, SaveDevice, Visibility,
};
use freebv_api::BlobHash;
use serde_json::{json, Value};

async fn set(t: &T, admin: &str, changes: Value) {
    let mut s = t.get("/admin/settings", Some(admin)).await.json();
    for (k, v) in changes.as_object().unwrap() {
        s[k] = v.clone();
    }
    let r = t
        .call(Method::PUT, "/admin/settings", Some(admin), Some(s))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
}

fn file(data: &[u8], name: &str) -> DeviceFile {
    DeviceFile {
        blob: BlobHash::of(data),
        name: name.into(),
        size: 1,
        kind: FileKind::Boardview,
        licence: Licence::OwnWork,
        label: String::new(),
    }
}

async fn public_device(t: &T, tok: &str, name: &str, files: &[&[u8]]) -> Device {
    let mut d = Device::new(name);
    for (i, f) in files.iter().enumerate() {
        let r = t.put_blob(Some(tok), f, false).await;
        assert!(r.status.is_success());
        d.files.push(file(f, &format!("f{i}.brd")));
    }
    let body = serde_json::to_value(SaveDevice {
        device: d.clone(),
        visibility: Visibility::Public,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(tok), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    d
}

#[tokio::test]
async fn blocked_files_go_away_and_stay_away() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let (_, moder) = t.user(&admin, "mod1", "moderator").await;
    let (_, reader) = t.user(&admin, "reader1", "reader").await;
    const BAD: &[u8] = b"a vendor file someone complained about";
    const GOOD: &[u8] = b"an open board";
    let d = public_device(&t, &up, "Laptop", &[BAD, GOOD]).await;
    let h = BlobHash::of(BAD);
    let block = json!({"hash": h, "reason": "complaint #12", "remove_from_devices": true});

    for tok in [&up, &reader] {
        let r = t
            .call(
                Method::POST,
                "/moderation/blocked",
                Some(tok),
                Some(block.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let r = t
        .call(
            Method::POST,
            "/moderation/blocked",
            Some(&moder),
            Some(json!({"hash": h, "reason": " "})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "a reason is needed");
    let r = t
        .call(
            Method::POST,
            "/moderation/blocked",
            Some(&moder),
            Some(block),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    assert_eq!(r.json()["devices_changed"], 1);
    assert_eq!(r.json()["file"]["blocked_by"], "mod1");

    // Out of the device, not downloadable, not uploadable, not addable.
    let info: DeviceInfo = serde_json::from_slice(
        &t.get(&format!("/devices/{}", d.id), Some(&reader))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(info.device.files.len(), 1);
    assert_eq!(info.device.files[0].blob, BlobHash::of(GOOD));
    for tok in [&up, &reader] {
        let r = t.get(&format!("/blobs/{h}"), Some(tok)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        t.get(&format!("/blobs/{h}"), Some(&moder)).await.status,
        StatusCode::NOT_FOUND,
        "moderators can read it only where they could before"
    );
    let r = t.put_blob(Some(&up), BAD, false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let mut d2 = Device::new("Again");
    d2.files.push(file(BAD, "again.brd"));
    let body = serde_json::to_value(SaveDevice {
        device: d2,
        visibility: Visibility::Private,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(&up), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    let list = t.get("/moderation/blocked", Some(&moder)).await.json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["reason"], "complaint #12");

    // Lifting the block lets it be uploaded again.
    let path = format!("/moderation/blocked/{h}");
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&reader), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&moder), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert!(t.put_blob(Some(&up), BAD, false).await.status.is_success());
    let audit = t.get("/admin/audit", Some(&admin)).await.json();
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(actions.contains(&"moderation.block"));
    assert!(actions.contains(&"moderation.unblock"));
}

#[tokio::test]
async fn public_servers_show_counts() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    public_device(&t, &up, "One", &[b"one"]).await;
    public_device(&t, &up, "Two", &[b"two"]).await;
    assert!(t.get("/info", None).await.json().get("stats").is_none());
    set(&t, &admin, json!({"join_mode": "public_open"})).await;
    let info = t.get("/info", None).await.json();
    assert_eq!(
        info["stats"],
        json!({"public_devices": 2, "contributors": 1})
    );
    assert!(info["features"]
        .as_array()
        .unwrap()
        .contains(&json!("submissions")));
}

async fn from(t: &T, ip: [u8; 4]) -> StatusCode {
    let mut req = Request::builder()
        .uri("/api/v1/info")
        .body(axum::body::Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ip, 5000))));
    t.send(req).await.status
}

#[tokio::test]
async fn requests_per_address_are_limited() {
    let t = T::new();
    let admin = t.setup_admin().await;
    set(&t, &admin, json!({"requests_per_minute": 30})).await;
    for _ in 0..30 {
        assert_eq!(from(&t, [10, 0, 0, 1]).await, StatusCode::OK);
    }
    assert_eq!(from(&t, [10, 0, 0, 1]).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(from(&t, [10, 0, 0, 2]).await, StatusCode::OK, "per address");
    let mut s = t.get("/admin/settings", Some(&admin)).await.json();
    s["requests_per_minute"] = json!(5);
    let r = t
        .call(Method::PUT, "/admin/settings", Some(&admin), Some(s))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "too low to be usable");
    set(&t, &admin, json!({"requests_per_minute": 0})).await;
    for _ in 0..100 {
        assert_eq!(from(&t, [10, 0, 0, 1]).await, StatusCode::OK);
    }
}
