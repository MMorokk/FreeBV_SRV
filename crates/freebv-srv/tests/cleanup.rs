//! Removing files nothing uses anymore.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::blob::Encoding;
use freebv_api::device::{Device, DeviceFile, FileKind, Licence, SaveDevice, Visibility};
use freebv_api::freebv_proto::{Note, Photo, Target};
use freebv_api::sync::{SyncItem, SyncPush, SyncRecord};
use freebv_api::BlobHash;
use freebv_srv::cleanup;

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

async fn device(t: &T, tok: &str, files: &[&[u8]], vis: Visibility) -> Device {
    let mut d = Device::new("Bench board");
    for (i, f) in files.iter().enumerate() {
        d.files.push(file(f, &format!("f{i}.brd")));
    }
    let body = serde_json::to_value(SaveDevice {
        device: d.clone(),
        visibility: vis,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(tok), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    d
}

/// Makes everything look two days old.
async fn age(t: &T) {
    t.state
        .db
        .run(|c| {
            c.execute_batch(
                "UPDATE blobs SET created = created - 172800;
                 UPDATE blob_refs SET created = created - 172800;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

async fn stored(t: &T, data: &[u8]) -> bool {
    let h = BlobHash::of(data);
    let row = t
        .state
        .db
        .run(move |c| freebv_srv::db::blob(c, &h))
        .await
        .unwrap();
    let on_disk = t
        .state
        .storage
        .exists(&h, Encoding::Identity)
        .await
        .unwrap()
        || t.state.storage.exists(&h, Encoding::Zstd).await.unwrap();
    assert_eq!(row.is_some(), on_disk, "database and storage agree");
    on_disk
}

async fn private_used(t: &T, tok: &str) -> u64 {
    t.get("/me", Some(tok)).await.json()["private_files_used"]
        .as_u64()
        .unwrap()
}

async fn run(t: &T) -> cleanup::Cleaned {
    cleanup::run(&t.state.db, &t.state.storage).await.unwrap()
}

#[tokio::test]
async fn unused_uploads_are_released_and_removed() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, ana) = t.user(&admin, "ana", "uploader").await;
    let (_, ben) = t.user(&admin, "ben", "uploader").await;
    let in_device: &[u8] = b"board in a device";
    let loose: &[u8] = b"uploaded, never used";
    let photo: &[u8] = b"photo on a synced note";
    let shared: &[u8] = b"also in ben's public device";
    for f in [in_device, loose, photo, shared] {
        assert!(t.put_blob(Some(&ana), f, true).await.status.is_success());
    }
    assert!(t
        .put_blob(Some(&ben), shared, false)
        .await
        .status
        .is_success());
    let d = device(&t, &ana, &[in_device], Visibility::Private).await;
    device(&t, &ben, &[shared], Visibility::Public).await;
    let mut n = Note::new(Target::Board, "see photo");
    n.photos.push(Photo {
        blob: BlobHash::of(photo),
        name: "p.jpg".into(),
    });
    let push = SyncPush {
        items: vec![SyncItem {
            board: BlobHash::of(in_device),
            record: SyncRecord::Note(n),
        }],
    };
    let r = t
        .call(
            Method::POST,
            "/sync",
            Some(&ana),
            Some(serde_json::to_value(push).unwrap()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());

    // Fresh uploads are left alone: the device may not exist yet.
    assert_eq!(run(&t).await, cleanup::Cleaned::default());
    let before = private_used(&t, &ana).await;

    age(&t).await;
    let c = run(&t).await;
    // Ana's loose upload and her copy of the shared file are released;
    // only the loose one is gone, ben's device still has the other.
    assert_eq!(c.references, 2, "{c:?}");
    assert_eq!(c.files, 1, "{c:?}");
    assert!(!stored(&t, loose).await);
    for f in [in_device, photo, shared] {
        assert!(stored(&t, f).await);
    }
    let after = private_used(&t, &ana).await;
    assert_eq!(
        before - after,
        (loose.len() + shared.len()) as u64,
        "private space freed"
    );

    // Deleting the device frees its (old) file at the next run.
    let r = t
        .call(
            Method::DELETE,
            &format!("/devices/{}", d.id),
            Some(&ana),
            None,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.json());
    let c = run(&t).await;
    assert_eq!((c.references, c.files), (1, 1), "{c:?}");
    assert!(!stored(&t, in_device).await);
    assert!(stored(&t, photo).await, "still on a synced note");

    // Uploading the same file again stores it again.
    assert!(t
        .put_blob(Some(&ana), loose, true)
        .await
        .status
        .is_success());
    assert!(stored(&t, loose).await);
}

#[tokio::test]
async fn withdrawn_submissions_leave_nothing_behind() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, carla) = t.user(&admin, "carla", "reader").await;
    let board: &[u8] = b"a submitted board";
    let r = t
        .send(
            axum::http::Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/blobs/{}?staged=true", BlobHash::of(board)))
                .header("authorization", format!("Bearer {carla}"))
                .body(axum::body::Body::from(board.to_vec()))
                .unwrap(),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.json());
    let mut d = Device::new("Submitted");
    d.files.push(file(board, "s.brd"));
    let body = serde_json::json!({ "device": d });
    let r = t
        .call(Method::POST, "/submissions", Some(&carla), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let id = r.json()["id"].as_str().unwrap().to_owned();
    age(&t).await;
    assert_eq!(run(&t).await.files, 0, "an open submission keeps its files");
    let r = t
        .call(
            Method::DELETE,
            &format!("/submissions/{id}"),
            Some(&carla),
            None,
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.json());
    age(&t).await;
    assert_eq!(run(&t).await.files, 1);
    assert!(!stored(&t, board).await);
}

async fn stage(t: &T, tok: &str, data: &[u8]) {
    let r = t
        .send(
            axum::http::Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/blobs/{}?staged=true", BlobHash::of(data)))
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::from(data.to_vec()))
                .unwrap(),
        )
        .await;
    assert!(r.status.is_success(), "{:?}", r.json());
}

async fn submit(t: &T, tok: &str, data: &[u8]) -> common::Reply {
    let mut d = Device::new("Submitted");
    d.files.push(file(data, "s.brd"));
    let body = serde_json::json!({ "device": d });
    t.call(Method::POST, "/submissions", Some(tok), Some(body))
        .await
}

/// Files go up first and the submission follows, maybe much later when they
/// are large. Neither the cleanup nor another submission's end in between
/// may take them away.
#[tokio::test]
async fn files_sent_ahead_of_their_submission_stay() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, carla) = t.user(&admin, "carla", "reader").await;
    let (one, two): (&[u8], &[u8]) = (b"first board", b"second board");
    stage(&t, &carla, one).await;
    assert_eq!(run(&t).await, cleanup::Cleaned::default());
    let r = submit(&t, &carla, one).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());

    stage(&t, &carla, two).await;
    let path = format!("/submissions/{}", r.json()["id"].as_str().unwrap());
    let r = t.call(Method::DELETE, &path, Some(&carla), None).await;
    assert!(r.status.is_success(), "{:?}", r.json());
    let r = submit(&t, &carla, two).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());

    // Sent but never submitted: gone after a day.
    let never: &[u8] = b"never submitted";
    stage(&t, &carla, never).await;
    age(&t).await;
    run(&t).await;
    assert!(!stored(&t, never).await && !stored(&t, one).await);
    assert!(stored(&t, two).await);
    // An old upload that is sent again counts as new.
    let again: &[u8] = b"sent again";
    stage(&t, &carla, again).await;
    age(&t).await;
    stage(&t, &carla, again).await;
    run(&t).await;
    assert!(stored(&t, again).await);
}
