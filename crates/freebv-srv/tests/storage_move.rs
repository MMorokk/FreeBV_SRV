//! Moving stored files to another place from the admin panel.

#![allow(clippy::unwrap_used)] // test helpers

mod common;

use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::{PW, T};
use freebv_srv::jobs::compress_pending;
use serde_json::{json, Value};

fn board(i: usize, lines: usize) -> Vec<u8> {
    (0..lines)
        .map(|k| format!("BOARD {i} PART U{k} NET PP3V3_S5 {}\n", k * 7 + i))
        .collect::<String>()
        .into_bytes()
}

/// Pseudo-random bytes that zstd can't shrink.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

async fn download(t: &T, token: &str, data: &[u8]) -> Vec<u8> {
    let h = blake3::hash(data).to_hex().to_string();
    let r = t.get(&format!("/blobs/{h}"), Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{h}");
    match r
        .headers
        .get(freebv_api::blob::ENCODING_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        Some("zstd") => zstd::decode_all(&r.body[..]).unwrap(),
        _ => r.body,
    }
}

async fn wait_done(t: &T, token: &str) -> Value {
    for _ in 0..600 {
        let s = t.get("/admin/storage", Some(token)).await.json();
        if s["last_move"]["state"] != "copying" {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the move did not finish");
}

async fn fill(t: &T, admin: &str) -> Vec<Vec<u8>> {
    let mut files = Vec::new();
    for i in 0..12 {
        let d = if i % 3 == 0 {
            noise(i as u64 + 1, 30_000)
        } else {
            board(i, 2_000)
        };
        let r = t.put_blob(Some(admin), &d, i % 2 == 0).await;
        assert!(r.status.is_success(), "{:?}", r.json());
        files.push(d);
    }
    // Some files are kept zstd-packed, some as they are.
    while compress_pending(&t.state.db, &t.state.storage, 16)
        .await
        .unwrap()
        > 0
    {}
    files
}

#[tokio::test]
async fn files_move_to_another_folder_and_stay_readable() {
    let t = T::on_disk();
    let admin = t.setup_admin().await;
    let files = fill(&t, &admin).await;

    let s = t.get("/admin/storage", Some(&admin)).await;
    assert_eq!(s.status, StatusCode::OK);
    let s = s.json();
    assert_eq!(s["current"]["kind"], "local");
    assert_eq!(s["blobs"], 12);
    assert_eq!(s["chosen_in_app"], false);

    // Only folder names inside the data folder.
    for bad in ["../escape", "/etc", "a/b", "tmp"] {
        let r = t
            .call(
                Method::POST,
                "/admin/storage/move",
                Some(&admin),
                Some(json!({"kind": "local", "folder": bad})),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({"kind": "local", "folder": "blobs"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "already there");

    let r = t
        .call(
            Method::POST,
            "/admin/storage/test",
            Some(&admin),
            Some(json!({"kind": "local", "folder": "blobs2"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.json());

    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({"kind": "local", "folder": "blobs2"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json());
    let s = wait_done(&t, &admin).await;
    assert_eq!(s["last_move"]["state"], "done", "{s}");
    assert_eq!(s["last_move"]["copied"], 12);
    assert_eq!(s["chosen_in_app"], true);
    let new_dir = t.data_dir().join("blobs2");
    assert_eq!(
        s["current"]["location"].as_str().unwrap(),
        std::path::absolute(&new_dir).unwrap().display().to_string()
    );

    // Every file reads back from the new place, even with the old one gone.
    std::fs::remove_dir_all(t.data_dir().join("blobs")).unwrap();
    for f in &files {
        assert_eq!(&download(&t, &admin, f).await, f);
    }
    // New uploads land in the new place.
    let extra = board(99, 500);
    assert!(t
        .put_blob(Some(&admin), &extra, false)
        .await
        .status
        .is_success());
    let h = blake3::hash(&extra).to_hex().to_string();
    assert!(new_dir
        .join("blobs")
        .join(&h[..2])
        .join(&h[2..4])
        .join(&h)
        .is_file());

    // The choice survives a restart.
    let saved = freebv_srv::storage_move::saved(&t.state.db.conn().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(saved.info().location, s["current"]["location"]);

    let audit = t.get("/admin/audit", Some(&admin)).await.json();
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"storage.move_start"));
    assert!(actions.contains(&"storage.move_done"));
}

#[tokio::test]
async fn only_storage_admins_with_two_factor_may_move() {
    let t = T::on_disk();
    let admin = t.setup_admin().await;
    let (_, moderator) = t.user(&admin, "mod_user", "moderator").await;
    let (_, uploader) = t.user(&admin, "up_user", "uploader").await;
    for tok in [&moderator, &uploader] {
        assert_eq!(
            t.get("/admin/storage", Some(tok)).await.status,
            StatusCode::FORBIDDEN
        );
        let r = t
            .call(
                Method::POST,
                "/admin/storage/move",
                Some(tok),
                Some(json!({"kind": "local", "folder": "stolen"})),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        t.get("/admin/storage", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    // An admin without two-factor sign-in is refused too.
    let (_, other_admin) = t.user(&admin, "admin_two", "admin").await;
    let r = t.get("/admin/storage", Some(&other_admin)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["code"], "two_factor_required");
    assert!(!t.data_dir().join("stolen").exists());
}

#[tokio::test]
async fn a_cancelled_or_failed_move_keeps_the_old_place() {
    let t = T::on_disk();
    let admin = t.setup_admin().await;
    let files = fill(&t, &admin).await;
    let before = t.get("/admin/storage", Some(&admin)).await.json()["current"].clone();

    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({"kind": "local", "folder": "elsewhere"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let r = t
        .call(Method::POST, "/admin/storage/cancel", Some(&admin), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let s = wait_done(&t, &admin).await;
    match s["last_move"]["state"].as_str().unwrap() {
        // The move may have finished before the cancel arrived.
        "done" => {}
        "cancelled" => {
            assert_eq!(s["current"], before);
            assert_eq!(s["chosen_in_app"], false);
            assert!(freebv_srv::storage_move::saved(&t.state.db.conn().unwrap())
                .unwrap()
                .is_none());
            // The compressor and uploads work as before.
            assert!(!t.state.storage.is_mirroring());
        }
        other => panic!("{other}"),
    }
    for f in &files {
        assert_eq!(&download(&t, &admin, f).await, f);
    }

    // A bucket that can't be reached is refused before anything starts.
    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({
                "kind": "s3", "endpoint": "http://127.0.0.1:9", "bucket": "b",
                "access_key_id": "k", "secret_access_key": "s", "allow_http": true
            })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.json());
    assert!(r.json()["message"].as_str().unwrap().contains("can't"));
    let r = t
        .call(
            Method::POST,
            "/admin/storage/test",
            Some(&admin),
            Some(json!({
                "kind": "s3", "endpoint": "http://x", "bucket": "b",
                "access_key_id": "k", "secret_access_key": "s"
            })),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "plain http needs allow_http"
    );
    let _ = PW;
}

/// Disk to a real S3-compatible bucket and back, when CI provides one.
#[tokio::test]
async fn files_move_to_s3_and_back() {
    let Ok(endpoint) = std::env::var("FREEBV_TEST_S3_ENDPOINT") else {
        assert!(
            std::env::var_os("FREEBV_REQUIRE_S3").is_none(),
            "S3 test endpoint missing"
        );
        eprintln!("skipping: FREEBV_TEST_S3_ENDPOINT not set");
        return;
    };
    let t = T::on_disk();
    let admin = t.setup_admin().await;
    let files = fill(&t, &admin).await;
    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({
                "kind": "s3",
                "endpoint": endpoint,
                "bucket": std::env::var("FREEBV_TEST_S3_BUCKET").unwrap_or_else(|_| "freebv".into()),
                "region": "us-east-1",
                "access_key_id": std::env::var("FREEBV_TEST_S3_KEY").unwrap_or_else(|_| "minioadmin".into()),
                "secret_access_key": std::env::var("FREEBV_TEST_S3_SECRET").unwrap_or_else(|_| "minioadmin".into()),
                "allow_http": true
            })),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json());
    let s = wait_done(&t, &admin).await;
    assert_eq!(s["last_move"]["state"], "done", "{s}");
    assert_eq!(s["current"]["kind"], "s3");
    let text = s.to_string();
    assert!(!text.contains("minioadmin"), "keys never leave the server");
    std::fs::remove_dir_all(t.data_dir().join("blobs")).unwrap();
    for f in &files {
        assert_eq!(&download(&t, &admin, f).await, f);
    }

    let r = t
        .call(
            Method::POST,
            "/admin/storage/move",
            Some(&admin),
            Some(json!({"kind": "local", "folder": "back_home"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let s = wait_done(&t, &admin).await;
    assert_eq!(s["last_move"]["state"], "done", "{s}");
    assert_eq!(s["current"]["kind"], "local");
    for f in &files {
        assert_eq!(&download(&t, &admin, f).await, f);
    }
}
