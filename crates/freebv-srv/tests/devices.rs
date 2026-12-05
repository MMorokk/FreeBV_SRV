//! Devices: who sees, changes and downloads what.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::device::{
    Device, DeviceFile, DeviceInfo, DeviceList, FileKind, Licence, SaveDevice, Visibility,
};
use freebv_api::BlobHash;
use serde_json::{json, Value};

struct S {
    t: T,
    admin: String,
    up: String,
    up2: String,
    reader: String,
    moder: String,
}

async fn setup() -> S {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "uploader1", "uploader").await;
    let (_, up2) = t.user(&admin, "uploader2", "uploader").await;
    let (_, reader) = t.user(&admin, "reader1", "reader").await;
    let (_, moder) = t.user(&admin, "mod1", "moderator").await;
    S {
        t,
        admin,
        up,
        up2,
        reader,
        moder,
    }
}

fn file(data: &[u8], name: &str, licence: Licence) -> DeviceFile {
    DeviceFile {
        blob: BlobHash::of(data),
        name: name.into(),
        size: 999_999, // the server puts the real size
        kind: FileKind::Boardview,
        licence,
        label: String::new(),
    }
}

async fn upload(t: &T, tok: &str, data: &[u8], private: bool) {
    let r = t.put_blob(Some(tok), data, private).await;
    assert!(r.status.is_success(), "{:?}", r.json());
}

fn body(d: &Device, v: Visibility) -> Value {
    serde_json::to_value(SaveDevice {
        device: d.clone(),
        visibility: v,
    })
    .unwrap()
}

async fn create(t: &T, tok: &str, d: &Device, v: Visibility) -> common::Reply {
    t.call(Method::POST, "/devices", Some(tok), Some(body(d, v)))
        .await
}

/// A device with one uploaded file, created by `tok`.
async fn device(t: &T, tok: &str, name: &str, v: Visibility) -> Device {
    let data = format!("board of {name}");
    upload(t, tok, data.as_bytes(), v == Visibility::Private).await;
    let mut d = Device::new(name);
    d.files.push(file(
        data.as_bytes(),
        &format!("{name}.brd"),
        Licence::OwnWork,
    ));
    let r = create(t, tok, &d, v).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    d
}

async fn list(t: &T, tok: Option<&str>, query: &str) -> DeviceList {
    let r = t.get(&format!("/devices{query}"), tok).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

fn names(l: &DeviceList) -> Vec<String> {
    let mut v: Vec<_> = l.devices.iter().map(|d| d.name.clone()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn visibility_decides_who_sees_and_downloads() {
    let s = setup().await;
    let t = &s.t;
    let public = device(t, &s.up, "Public one", Visibility::Public).await;
    let private = device(t, &s.up, "Private one", Visibility::Private).await;
    let unlisted = device(t, &s.up, "Unlisted one", Visibility::Unlisted).await;

    // The owner lists all three; others only the public one.
    assert_eq!(
        names(&list(t, Some(&s.up), "").await),
        ["Private one", "Public one", "Unlisted one"]
    );
    for tok in [&s.reader, &s.up2, &s.moder, &s.admin] {
        assert_eq!(names(&list(t, Some(tok), "").await), ["Public one"]);
    }
    assert!(list(t, Some(&s.reader), "?mine=true")
        .await
        .devices
        .is_empty());

    // Reading one device.
    let get =
        |id: String, tok: String| async move { t.get(&format!("/devices/{id}"), Some(&tok)).await };
    let r = get(public.id.to_string(), s.reader.clone()).await;
    assert_eq!(r.status, StatusCode::OK);
    let info: DeviceInfo = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(info.owner, "uploader1");
    assert_eq!(info.device.meta.author, "uploader1");
    assert_eq!(
        info.device.files[0].size,
        "board of Public one".len() as u64
    );
    assert!(!info.can_edit);
    assert_eq!(
        get(unlisted.id.to_string(), s.reader.clone()).await.status,
        StatusCode::OK
    );
    for tok in [&s.reader, &s.moder, &s.admin] {
        assert_eq!(
            get(private.id.to_string(), tok.clone()).await.status,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        get(private.id.to_string(), s.up.clone()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get("not-an-id".into(), s.up.clone()).await.status,
        StatusCode::NOT_FOUND
    );

    // Downloads. The reader uploaded none of these files.
    let blob = |d: &Device, q: &str| format!("/blobs/{}{q}", d.files[0].blob);
    assert_eq!(
        t.get(&blob(&public, ""), Some(&s.reader)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.get(&blob(&private, ""), Some(&s.reader)).await.status,
        StatusCode::NOT_FOUND
    );
    let q = format!("?device={}", private.id);
    assert_eq!(
        t.get(&blob(&private, &q), Some(&s.reader)).await.status,
        StatusCode::NOT_FOUND
    );
    // An unlisted device's files need the device id.
    assert_eq!(
        t.get(&blob(&unlisted, ""), Some(&s.reader)).await.status,
        StatusCode::NOT_FOUND
    );
    let q = format!("?device={}", unlisted.id);
    let r = t.get(&blob(&unlisted, &q), Some(&s.reader)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, b"board of Unlisted one");
    // Naming the wrong device doesn't help.
    let q = format!("?device={}", public.id);
    assert_eq!(
        t.get(&blob(&unlisted, &q), Some(&s.reader)).await.status,
        StatusCode::NOT_FOUND
    );

    // Not signed in: nothing on a private server.
    assert_eq!(
        t.get("/devices", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        t.get(&blob(&public, ""), None).await.status,
        StatusCode::NOT_FOUND
    );
    // A public server with anonymous reading shows public devices only.
    let r = t
        .call(
            Method::PUT,
            "/admin/settings",
            Some(&s.admin),
            Some(json!({"join_mode": "public_open", "anonymous_read": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert_eq!(names(&list(t, None, "").await), ["Public one"]);
    assert_eq!(t.get(&blob(&public, ""), None).await.status, StatusCode::OK);
    assert_eq!(
        t.get(&blob(&private, ""), None).await.status,
        StatusCode::NOT_FOUND
    );
    let q = format!("?device={}", unlisted.id);
    assert_eq!(
        t.get(&blob(&unlisted, &q), None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.get("/devices?mine=true", None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn adding_needs_rights_and_uploaded_files() {
    let s = setup().await;
    let t = &s.t;
    // Readers can't add devices (they submit for review, later).
    upload(t, &s.up, b"shared file", false).await;
    let mut d = Device::new("X");
    d.files
        .push(file(b"shared file", "x.brd", Licence::Unknown));
    for v in [
        Visibility::Public,
        Visibility::Private,
        Visibility::Unlisted,
    ] {
        assert_eq!(
            create(t, &s.reader, &d, v).await.status,
            StatusCode::FORBIDDEN
        );
    }
    // A file nobody uploaded, and someone else's private file.
    let mut d2 = Device::new("Y");
    d2.files
        .push(file(b"never uploaded", "y.brd", Licence::Unknown));
    assert_eq!(
        create(t, &s.up, &d2, Visibility::Public).await.status,
        StatusCode::BAD_REQUEST
    );
    upload(t, &s.up2, b"secret of up2", true).await;
    let mut d3 = Device::new("Z");
    d3.files
        .push(file(b"secret of up2", "z.brd", Licence::Unknown));
    let r = create(t, &s.up, &d3, Visibility::Public).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r2 = create(t, &s.up, &d2, Visibility::Public).await;
    assert_eq!(
        r.json()["code"],
        r2.json()["code"],
        "same answer as missing"
    );

    // Another uploader's public file is fine once it is in a public device.
    let r = create(t, &s.up, &d, Visibility::Public).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let mut d4 = Device::new("Reuse");
    d4.files
        .push(file(b"shared file", "x.brd", Licence::Unknown));
    let r = create(t, &s.up2, &d4, Visibility::Private).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());

    // Same id twice.
    assert_eq!(
        create(t, &s.up, &d, Visibility::Public).await.status,
        StatusCode::CONFLICT
    );
    // Bad device.
    let mut bad = Device::new("ok");
    bad.name = "\u{7}".into();
    assert_eq!(
        create(t, &s.up, &bad, Visibility::Public).await.status,
        StatusCode::BAD_REQUEST
    );
    // Anyone's tombstone.
    let mut dead = Device::new("dead");
    dead.meta.delete();
    assert_eq!(
        create(t, &s.up, &dead, Visibility::Public).await.status,
        StatusCode::BAD_REQUEST
    );

    // Private devices are refused when the server keeps no private files.
    let r = t
        .call(
            Method::PUT,
            "/admin/settings",
            Some(&s.admin),
            Some(json!({"private_files_enabled": false})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let e = Device::new("private");
    assert_eq!(
        create(t, &s.up, &e, Visibility::Private).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn open_licences_only() {
    let s = setup().await;
    let t = &s.t;
    let r = t
        .call(
            Method::PUT,
            "/admin/settings",
            Some(&s.admin),
            Some(json!({"allowed_content": "open_licences_only"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    upload(t, &s.up, b"vendor file", false).await;
    upload(t, &s.up, b"own file", false).await;
    for (lic, public_ok) in [
        (Licence::Unknown, false),
        (Licence::Proprietary, false),
        (Licence::CcBySa, true),
        (Licence::OwnWork, true),
    ] {
        let data: &[u8] = if public_ok {
            b"own file"
        } else {
            b"vendor file"
        };
        let mut d = Device::new("L");
        d.files.push(file(data, "f.brd", lic));
        let r = create(t, &s.up, &d, Visibility::Public).await;
        assert_eq!(r.status.is_success(), public_ok, "{lic:?}: {:?}", r.json());
        // Private devices are the owner's own business.
        let mut d = Device::new("L");
        d.files.push(file(data, "f.brd", lic));
        let r = create(t, &s.up, &d, Visibility::Private).await;
        assert_eq!(r.status, StatusCode::CREATED, "{lic:?}");
    }
}

#[tokio::test]
async fn changing_and_deleting() {
    let s = setup().await;
    let t = &s.t;
    let mut d = device(t, &s.up, "Board", Visibility::Public).await;
    let put = |d: &Device, v: Visibility, tok: &str| {
        let path = format!("/devices/{}", d.id);
        let b = body(d, v);
        let tok = tok.to_owned();
        async move { t.call(Method::PUT, &path, Some(&tok), Some(b)).await }
    };
    let first: DeviceInfo =
        serde_json::from_slice(&t.get(&format!("/devices/{}", d.id), Some(&s.up)).await.body)
            .unwrap();

    d.board_number = "820-02020".into();
    // Other uploaders and readers can't.
    assert_eq!(
        put(&d, Visibility::Public, &s.up2).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(&d, Visibility::Public, &s.reader).await.status,
        StatusCode::FORBIDDEN
    );
    // The owner can.
    let r = put(&d, Visibility::Public, &s.up).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let info: DeviceInfo = serde_json::from_slice(&r.body).unwrap();
    assert!(info.can_edit);
    assert_eq!(info.device.meta.created_ms, first.device.meta.created_ms);
    assert!(info.device.meta.updated_ms > first.device.meta.updated_ms);
    // A moderator can edit public devices; the owner stays.
    d.tags.push("checked".into());
    let r = put(&d, Visibility::Public, &s.moder).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let info: DeviceInfo = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(info.owner, "uploader1");
    assert_eq!(info.device.meta.author, "uploader1");
    // The address and the body must name the same device.
    let other = Device::new("other");
    let r = t
        .call(
            Method::PUT,
            &format!("/devices/{}", d.id),
            Some(&s.up),
            Some(body(&other, Visibility::Public)),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Made private, moderators lose it.
    assert_eq!(
        put(&d, Visibility::Private, &s.up).await.status,
        StatusCode::OK
    );
    assert_eq!(
        put(&d, Visibility::Public, &s.moder).await.status,
        StatusCode::NOT_FOUND
    );
    let del = |tok: &str| {
        let path = format!("/devices/{}", d.id);
        let tok = tok.to_owned();
        async move { t.call(Method::DELETE, &path, Some(&tok), None).await }
    };
    assert_eq!(del(&s.moder).await.status, StatusCode::NOT_FOUND);
    assert_eq!(del(&s.up2).await.status, StatusCode::NOT_FOUND);
    assert_eq!(del(&s.up).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        t.get(&format!("/devices/{}", d.id), Some(&s.up))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // A moderator can delete a public device.
    let p = device(t, &s.up, "Spam", Visibility::Public).await;
    let r = t
        .call(
            Method::DELETE,
            &format!("/devices/{}", p.id),
            Some(&s.moder),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // Every change is in the audit log.
    let r = t.get("/admin/audit?limit=50", Some(&s.admin)).await;
    let actions: Vec<String> = r
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    for a in ["device.create", "device.update", "device.delete"] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }
}

#[tokio::test]
async fn search_and_pages() {
    let s = setup().await;
    let t = &s.t;
    for i in 0..7 {
        let mut d = Device::new(&format!("MacBook Pro {i}"));
        d.board_number = format!("820-0{i}");
        d.tags.push(if i % 2 == 0 { "even" } else { "odd" }.into());
        let r = create(t, &s.up, &d, Visibility::Public).await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
    let mut d = Device::new("ThinkPad 100%_done");
    d.files.clear();
    create(t, &s.up, &d, Visibility::Public).await;

    assert_eq!(
        list(t, Some(&s.reader), "?q=macbook").await.devices.len(),
        7
    );
    assert_eq!(
        list(t, Some(&s.reader), "?q=MACBOOK+even")
            .await
            .devices
            .len(),
        4
    );
    assert_eq!(
        names(&list(t, Some(&s.reader), "?q=820-03").await),
        ["MacBook Pro 3"]
    );
    // LIKE wildcards are plain characters.
    assert!(list(t, Some(&s.reader), "?q=%25").await.devices.len() == 1);
    assert!(list(t, Some(&s.reader), "?q=_").await.devices.len() == 1);
    assert!(list(t, Some(&s.reader), "?q=nothing-matches")
        .await
        .devices
        .is_empty());

    // Pages of 3 cover everything once, newest first.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let q = match &cursor {
            Some(c) => format!("?limit=3&cursor={c}"),
            None => "?limit=3".into(),
        };
        let page = list(t, Some(&s.reader), &q).await;
        assert!(page.devices.len() <= 3);
        seen.extend(page.devices.iter().map(|d| (d.updated_ms, d.id)));
        match page.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    assert_eq!(seen.len(), 8);
    let mut sorted = seen.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, sorted);
    assert_eq!(
        t.get("/devices?cursor=garbage", Some(&s.reader))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}
