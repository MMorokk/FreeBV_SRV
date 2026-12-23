//! Reading files in the sandboxed parser and searching what was found.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::PathBuf;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::device::{Device, DeviceFile, FileKind, Licence, SaveDevice, Visibility};
use freebv_api::search::SearchResults;
use freebv_api::BlobHash;
use serde_json::Value;

fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_freebv-srv"))
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

#[test]
fn the_sandbox_holds() {
    let out = std::process::Command::new(exe())
        .args(["extract", "selftest"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines();
    let first = lines.next().unwrap_or_default();
    let r: Value = serde_json::from_str(first)
        .unwrap_or_else(|e| panic!("{e}: {stdout} / {}", String::from_utf8_lossy(&out.stderr)));
    eprintln!("sandbox: {r} ({})", out.status);
    let wrote = lines.any(|l| l == "wrote");
    if cfg!(unix) {
        assert_eq!(r["limits"], true);
        assert!(!wrote, "no file writes");
        assert_eq!(r["spawn"], false, "no child processes");
    } else {
        assert!(out.status.success());
    }
    if r["filesystem"] == true {
        assert_eq!(r["read_file"], false);
    } else if cfg!(target_os = "linux") {
        eprintln!("this kernel has no Landlock; filesystem access is not blocked");
    }
    if r["network"] == true {
        assert_eq!(r["connect"], false);
    }
}

#[tokio::test]
async fn bad_files_fail_cleanly() {
    let exe = exe();
    use freebv_srv::extract::{run, Kind};
    for (kind, data) in [
        (Kind::Boardview, b"not a board".to_vec()),
        (Kind::Pdf, b"%PDF-1.4 broken".to_vec()),
        (Kind::Boardview, Vec::new()),
    ] {
        assert!(run(&exe, kind, "brd", data).await.is_err());
    }
    let s = run(&exe, Kind::Boardview, "brd", fixture("mlab-ALTIMET02.brd"))
        .await
        .unwrap();
    assert!(s.parts.iter().any(|p| p == "U1"), "{s:?}");
    assert!(s.nets.iter().any(|n| n == "MISO"));
    let s = run(
        &exe,
        Kind::Pdf,
        "pdf",
        fixture("mlab-ALTIMET02-schematic.pdf"),
    )
    .await
    .unwrap();
    assert!(
        s.text.contains("MS5611"),
        "{}",
        &s.text[..200.min(s.text.len())]
    );
}

async fn upload(t: &T, tok: &str, data: &[u8]) -> BlobHash {
    let r = t.put_blob(Some(tok), data, false).await;
    assert!(r.status.is_success(), "{:?}", r.json());
    BlobHash::of(data)
}

fn file(hash: BlobHash, name: &str, kind: FileKind) -> DeviceFile {
    DeviceFile {
        blob: hash,
        name: name.into(),
        size: 0,
        kind,
        licence: Licence::OwnWork,
        label: String::new(),
    }
}

async fn index_all(t: &T) {
    while freebv_srv::jobs::index_pending(&t.state, 8).await.unwrap() > 0 {}
}

async fn search(t: &T, tok: Option<&str>, q: &str) -> SearchResults {
    let r = t
        .get(&format!("/search?q={}", q.replace(' ', "+")), tok)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

#[tokio::test]
async fn finds_parts_nets_and_pdf_text() {
    let t = T::new();
    t.state.set_extractor(Some(exe()));
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "uploader1", "uploader").await;
    let (_, up2) = t.user(&admin, "uploader2", "uploader").await;
    let (_, reader) = t.user(&admin, "reader1", "reader").await;

    let brd = upload(&t, &up, &fixture("mlab-ALTIMET02.brd")).await;
    let pdf = upload(&t, &up, &fixture("mlab-ALTIMET02-schematic.pdf")).await;
    let junk = upload(&t, &up, b"this is no boardview").await;
    let mut d = Device::new("Altimeter");
    d.files
        .push(file(brd, "ALTIMET02.brd", FileKind::Boardview));
    d.files
        .push(file(pdf, "schematic.pdf", FileKind::Schematic));
    d.files.push(file(junk, "broken.brd", FileKind::Boardview));
    let save = |d: &Device, v: Visibility| {
        serde_json::to_value(SaveDevice {
            device: d.clone(),
            visibility: v,
        })
        .unwrap()
    };
    let r = t
        .call(
            Method::POST,
            "/devices",
            Some(&up),
            Some(save(&d, Visibility::Public)),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    // Someone else's private device with the same board.
    let mut p = Device::new("Private copy");
    p.files.push(file(brd, "x.brd", FileKind::Boardview));
    let r = t
        .call(
            Method::POST,
            "/devices",
            Some(&up2),
            Some(save(&p, Visibility::Private)),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);

    assert!(search(&t, Some(&reader), "MISO").await.pending > 0);
    index_all(&t).await;

    // A net.
    let r = search(&t, Some(&reader), "MISO").await;
    assert_eq!(r.pending, 0);
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].device.name, "Altimeter");
    assert_eq!(r.hits[0].nets, ["MISO"]);
    // PDF text, with a snippet.
    let r = search(&t, Some(&reader), "MS5611").await;
    assert_eq!(r.hits.len(), 1);
    assert!(r.hits[0].text[0].snippet.contains("MS5611"));
    assert_eq!(r.hits[0].text[0].file, "schematic.pdf");
    // A part, together with the device name.
    let r = search(&t, Some(&reader), "altimeter U1").await;
    assert_eq!(r.hits.len(), 1);
    assert!(r.hits[0].parts.iter().any(|p| p == "U1"));
    // The owner of the private copy finds both; others only the public one.
    assert_eq!(search(&t, Some(&up2), "MISO").await.hits.len(), 2);
    assert_eq!(search(&t, Some(&up), "MISO").await.hits.len(), 1);
    assert!(search(&t, Some(&reader), "nothing-like-this")
        .await
        .hits
        .is_empty());

    // Changes reach the index: made private, it is gone for others.
    let r = t
        .call(
            Method::PUT,
            &format!("/devices/{}", d.id),
            Some(&up),
            Some(save(&d, Visibility::Private)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    index_all(&t).await;
    assert!(search(&t, Some(&reader), "MISO").await.hits.is_empty());
    assert_eq!(search(&t, Some(&up), "MISO").await.hits.len(), 1);
    // Deleted, it is gone for everyone.
    let r = t
        .call(
            Method::DELETE,
            &format!("/devices/{}", d.id),
            Some(&up),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    index_all(&t).await;
    assert!(search(&t, Some(&up), "altimeter").await.hits.is_empty());

    // Not signed in on a private server.
    assert_eq!(
        t.get("/search?q=MISO", None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

async fn save(t: &T, tok: &str, d: &Device) {
    let body = serde_json::to_value(SaveDevice {
        device: d.clone(),
        visibility: Visibility::Public,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(tok), Some(body.clone()))
        .await;
    if r.status == StatusCode::CONFLICT {
        let path = format!("/devices/{}", d.id);
        let r = t.call(Method::PUT, &path, Some(tok), Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    } else {
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    }
}

/// One file missing from storage (a partial restore, say) must not keep
/// every other file from being read and packed.
#[tokio::test]
async fn a_missing_file_does_not_hold_up_the_others() {
    let t = T::new();
    t.state.set_extractor(Some(exe()));
    let admin = t.setup_admin().await;
    let lost = upload(&t, &admin, &b"lost board ".repeat(500)).await;
    let mut a = Device::new("Lost");
    a.files.push(file(lost, "lost.brd", FileKind::Boardview));
    save(&t, &admin, &a).await;
    (t.state.storage)
        .delete(&lost, freebv_api::blob::Encoding::Identity)
        .await
        .unwrap();
    let brd = upload(&t, &admin, &fixture("mlab-ALTIMET02.brd")).await;
    let mut b = Device::new("Altimeter");
    b.files.push(file(brd, "x.brd", FileKind::Boardview));
    save(&t, &admin, &b).await;

    index_all(&t).await;
    assert_eq!(search(&t, Some(&admin), "MISO").await.hits.len(), 1);
    let (db, storage) = (&t.state.db, &t.state.storage);
    while freebv_srv::jobs::compress_pending(db, storage, 1)
        .await
        .unwrap()
        > 0
    {}
}

/// A file first listed as the wrong kind is read again once that is
/// corrected.
#[tokio::test]
async fn correcting_a_files_kind_reads_it_again() {
    let t = T::new();
    t.state.set_extractor(Some(exe()));
    let admin = t.setup_admin().await;
    let brd = upload(&t, &admin, &fixture("mlab-ALTIMET02.brd")).await;
    let mut d = Device::new("Altimeter");
    d.files.push(file(brd, "x.brd", FileKind::Schematic));
    save(&t, &admin, &d).await;
    index_all(&t).await;
    assert!(search(&t, Some(&admin), "MISO").await.hits.is_empty());
    d.files[0].kind = FileKind::Boardview;
    save(&t, &admin, &d).await;
    index_all(&t).await;
    assert_eq!(search(&t, Some(&admin), "MISO").await.hits.len(), 1);
}
