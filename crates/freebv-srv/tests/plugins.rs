//! Plugins: installing signed packages, server hooks, required app plugins.

#![allow(clippy::unwrap_used)]

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::T;
use freebv_api::device::{Device, DeviceFile, FileKind, Licence};
use freebv_api::info::ServerInfo;
use freebv_api::plugin::PluginInfo;
use freebv_api::submission::{Submission, SubmissionState, SubmitRequest};
use freebv_api::BlobHash;
use freebv_plugin_host::package::{generate_key, pack, sha256_hex};
use serde_json::json;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plugins")
            .join(name),
    )
    .unwrap()
}

fn manifest(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

/// A signed package of `wasm` with `manifest`, its version set to `version`.
fn package(manifest: &str, version: &str, wasm: &[u8], key: &str) -> Vec<u8> {
    let m = manifest.replace("version = \"0.1.0\"", &format!("version = \"{version}\""));
    pack(&m, wasm, key).unwrap()
}

fn guard(version: &str, key: &str) -> Vec<u8> {
    package(
        &manifest("upload-guard.toml"),
        version,
        &fixture("upload_guard.wasm"),
        key,
    )
}

async fn install(t: &T, tok: &str, pkg: Vec<u8>, query: &str) -> common::Reply {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/admin/plugins?{query}"))
        .header("authorization", format!("Bearer {tok}"))
        .header("content-type", "application/octet-stream")
        .body(Body::from(pkg))
        .unwrap();
    t.send(req).await
}

async fn install_ok(t: &T, tok: &str, pkg: Vec<u8>, query: &str) -> PluginInfo {
    let r = install(t, tok, pkg, query).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

async fn info(t: &T) -> ServerInfo {
    serde_json::from_slice(&t.get("/info", None).await.body).unwrap()
}

async fn patch(t: &T, tok: &str, id: &str, body: serde_json::Value) -> common::Reply {
    t.call(
        Method::PATCH,
        &format!("/admin/plugins/{id}"),
        Some(tok),
        Some(body),
    )
    .await
}

const EXE: &[u8] = b"MZ\x90\x00 a windows program";

#[tokio::test]
async fn server_plugin_checks_uploads_and_is_listed() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let (sk, pk) = generate_key().unwrap();

    // Only admins manage plugins.
    let r = install(&t, &up, guard("0.1.0", &sk), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        t.get("/admin/plugins", Some(&up)).await.status,
        StatusCode::FORBIDDEN
    );

    let p = install_ok(&t, &admin, guard("0.1.0", &sk), "").await;
    assert_eq!(p.kind, "server");
    assert_eq!(p.key, pk);
    assert_eq!(
        p.hooks,
        ["upload.validate", "submission.review", "search.index"]
    );
    assert_eq!(p.granted, p.requested);

    // Uploads go through it.
    let r = t.put_blob(Some(&up), EXE, false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let msg = r.json()["message"].as_str().unwrap().to_owned();
    assert!(msg.starts_with("Upload guard: programs"), "{msg}");
    assert!(t
        .put_blob(Some(&up), b"a board", false)
        .await
        .status
        .is_success());
    let log = t
        .get("/admin/plugins/upload-guard/log", Some(&admin))
        .await
        .json();
    assert!(
        log[1]["message"].as_str().unwrap().contains("2 so far"),
        "{log}"
    );

    // Everyone can see what runs on the server, and what it may do.
    let i = info(&t).await;
    assert_eq!(i.plugins.len(), 1);
    assert_eq!(i.plugins[0].kind, "server");
    assert!(i.plugins[0].permissions.contains(&"upload.read".to_owned()));
    // Server plugins can't be downloaded.
    assert_eq!(
        t.get("/plugins/upload-guard/package", None).await.status,
        StatusCode::NOT_FOUND
    );

    // Taking away upload.read stops the hook.
    let r = patch(
        &t,
        &admin,
        "upload-guard",
        json!({"granted": ["server.kv"]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert!(t.put_blob(Some(&up), EXE, false).await.status.is_success());
    // It can't be granted what it never asked for.
    let r = patch(
        &t,
        &admin,
        "upload-guard",
        json!({"granted": ["net:example.com"]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Removing it removes it everywhere.
    let r = t
        .call(
            Method::DELETE,
            "/admin/plugins/upload-guard",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(info(&t).await.plugins.is_empty());
}

#[tokio::test]
async fn updates_are_checked() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (sk, _) = generate_key().unwrap();
    let (other, other_pk) = generate_key().unwrap();
    install_ok(&t, &admin, guard("0.2.0", &sk), "").await;
    patch(
        &t,
        &admin,
        "upload-guard",
        json!({"granted": ["upload.read"]}),
    )
    .await;

    // Older, or same version with other contents: refused.
    let r = install(&t, &admin, guard("0.1.0", &sk), "").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.json());
    let mut same =
        manifest("upload-guard.toml").replace("version = \"0.1.0\"", "version = \"0.2.0\"");
    same = same.replace("description = \"", "description = \"Changed. ");
    let r = install(
        &t,
        &admin,
        pack(&same, &fixture("upload_guard.wasm"), &sk).unwrap(),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.json());

    // Another key needs the admin to confirm it.
    let r = install(&t, &admin, guard("0.3.0", &other), "").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.json());
    let p = install_ok(&t, &admin, guard("0.3.0", &other), "new_key=true").await;
    assert_eq!(p.key, other_pk);
    assert_eq!(p.version, "0.3.0");
    // The update kept the admin's narrower grants.
    assert_eq!(p.granted, ["upload.read"]);

    // Junk and unsigned packages are refused.
    let r = install(&t, &admin, b"not a package".to_vec(), "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_check_that_keeps_failing_keeps_refusing() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let (sk, _) = generate_key().unwrap();
    let m = manifest("upload-guard.toml")
        .replace("id = \"upload-guard\"", "id = \"hostile-server\"")
        .replace("name = \"Upload guard\"", "name = \"Hostile\"");
    install_ok(
        &t,
        &admin,
        package(&m, "0.1.0", &fixture("hostile_server.wasm"), &sk),
        "",
    )
    .await;

    // A check that did not finish refuses the file...
    for i in 0..3u8 {
        let r = t.put_blob(Some(&up), &[b'x', i], false).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
        assert!(r.json()["message"]
            .as_str()
            .unwrap()
            .contains("could not check"));
    }
    // ...however often it fails: files made to break the check must not
    // turn it off.
    let r = t.put_blob(Some(&up), b"x3", false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    let list: Vec<PluginInfo> =
        serde_json::from_slice(&t.get("/admin/plugins", Some(&admin)).await.body).unwrap();
    assert!(list[0].error.as_deref().unwrap().contains("in a row"));
    assert_eq!(list[0].faults, 4);

    // The admin decides to go without it.
    patch(&t, &admin, "hostile-server", json!({"enabled": false})).await;
    let r = t.put_blob(Some(&up), b"x4", false).await;
    assert!(r.status.is_success(), "{:?}", r.json());
}

#[tokio::test]
async fn an_enabled_check_that_cannot_start_refuses_files() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let (sk, _) = generate_key().unwrap();
    install_ok(&t, &admin, guard("0.1.0", &sk), "").await;
    // The stored package is damaged; the server starts again.
    t.state
        .db
        .conn()
        .unwrap()
        .execute("UPDATE plugins SET package = x'00'", [])
        .unwrap();
    t.state.load_plugins();
    let r = t.put_blob(Some(&up), b"a board", false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    patch(&t, &admin, "upload-guard", json!({"enabled": false})).await;
    let r = t.put_blob(Some(&up), b"a board", false).await;
    assert!(r.status.is_success(), "{:?}", r.json());
}

fn file(data: &[u8], name: &str) -> DeviceFile {
    DeviceFile {
        blob: BlobHash::of(data),
        name: name.into(),
        size: data.len() as u64,
        kind: FileKind::Boardview,
        licence: Licence::OwnWork,
        label: String::new(),
    }
}

#[tokio::test]
async fn plugin_notes_keep_trusted_submissions_for_review() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (ana_id, ana) = t.user(&admin, "ana", "reader").await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{ana_id}"),
            Some(&admin),
            Some(json!({"trusted": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let (sk, _) = generate_key().unwrap();
    install_ok(&t, &admin, guard("0.1.0", &sk), "").await;

    const BOARD: &[u8] = b"an open board";
    let r = t
        .send(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/blobs/{}?staged=true", BlobHash::of(BOARD)))
                .header("authorization", format!("Bearer {ana}"))
                .body(Body::from(BOARD.to_vec()))
                .unwrap(),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.json());
    let mut d = Device::new("Laptop");
    d.files.push(file(BOARD, "laptop.brd"));
    let req = SubmitRequest {
        target: None,
        device: d,
        records: Vec::new(),
        message: String::new(),
    };
    let r = t
        .call(
            Method::POST,
            "/submissions",
            Some(&ana),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let s: Submission = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(s.state, SubmissionState::Pending);
    assert_eq!(s.plugin_notes.len(), 1);
    assert_eq!(s.plugin_notes[0].plugin, "upload-guard");
    assert_eq!(s.plugin_notes[0].note, "files only, no notes or readings");

    // Changing the submission runs the checks on the new content.
    t.state
        .db
        .conn()
        .unwrap()
        .execute(
            "UPDATE submission_plugin_notes SET note = 'about the old content'",
            [],
        )
        .unwrap();
    let r = t
        .call(
            Method::PUT,
            &format!("/submissions/{}", s.id),
            Some(&ana),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let s: Submission = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(s.plugin_notes.len(), 1);
    assert_eq!(s.plugin_notes[0].note, "files only, no notes or readings");
}

#[tokio::test]
async fn required_app_plugins_are_offered_for_consent() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (sk, pk) = generate_key().unwrap();
    let hello = package(
        &manifest("hello.toml"),
        "0.1.0",
        &fixture("hello.wasm"),
        &sk,
    );

    // A required plugin needs public source.
    let no_source: String = manifest("hello.toml")
        .lines()
        .filter(|l| !l.starts_with("source"))
        .map(|l| format!("{l}\n"))
        .collect();
    let r = install(
        &t,
        &admin,
        package(&no_source, "0.1.0", &fixture("hello.wasm"), &sk),
        "required=true",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.json());

    let p = install_ok(&t, &admin, hello.clone(), "required=true").await;
    assert_eq!(p.kind, "viewer");
    assert!(p.required);
    // App plugins are granted by each person in the app, never by the server.
    assert!(p.granted.is_empty());
    assert!(p.hooks.is_empty());
    let r = patch(&t, &admin, "hello", json!({"granted": ["board.read"]})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let i = info(&t).await;
    let h = &i.plugins[0];
    assert!(h.required);
    assert_eq!(h.key, pk);
    assert!(h.permissions.contains(&"board.read".to_owned()));
    // Anyone can fetch it to look before joining; it matches /info.
    let r = t.get("/plugins/hello/package", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(sha256_hex(&r.body), h.hash);
    assert_eq!(r.body, hello);

    // Turned off: gone from /info and not downloadable.
    patch(&t, &admin, "hello", json!({"enabled": false})).await;
    assert!(info(&t).await.plugins.is_empty());
    assert_eq!(
        t.get("/plugins/hello/package", None).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn search_words_from_plugins_are_found() {
    let t = T::new();
    t.state.set_extractor(Some(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_freebv-srv"
    ))));
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "up1", "uploader").await;
    let (sk, _) = generate_key().unwrap();
    install_ok(&t, &admin, guard("0.1.0", &sk), "").await;

    let brd = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mlab-ALTIMET02.brd"),
    )
    .unwrap();
    assert!(t.put_blob(Some(&up), &brd, false).await.status.is_success());
    let mut d = Device::new("Altimeter");
    d.files.push(file(&brd, "ALTIMET02.brd"));
    let body = serde_json::to_value(freebv_api::device::SaveDevice {
        device: d,
        visibility: freebv_api::device::Visibility::Public,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(&up), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    while freebv_srv::jobs::index_pending(&t.state, 8).await.unwrap() > 0 {}

    let r: freebv_api::search::SearchResults =
        serde_json::from_slice(&t.get("/search?q=fbv-indexed", Some(&up)).await.body).unwrap();
    assert_eq!(r.hits.len(), 1, "{r:?}");
    assert_eq!(r.hits[0].device.name, "Altimeter");
}
