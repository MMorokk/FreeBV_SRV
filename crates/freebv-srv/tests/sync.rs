//! Notes and readings sync: merging, order of changes, privacy, limits.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::freebv_proto::{Note, Photo, Quantity, Reading, ReadingSet, SetKind, Target};
use freebv_api::sync::{SyncItem, SyncPage, SyncPush, SyncPushed, SyncRecord};
use freebv_api::BlobHash;
use serde_json::{json, Value};

const BOARD: BlobHash = BlobHash::from_bytes([0xab; 32]);

fn item(r: SyncRecord) -> SyncItem {
    SyncItem {
        board: BOARD,
        record: r,
    }
}

async fn push(t: &T, tok: &str, items: Vec<SyncItem>) -> common::Reply {
    let body = serde_json::to_value(SyncPush { items }).unwrap();
    t.call(Method::POST, "/sync", Some(tok), Some(body)).await
}

async fn push_ok(t: &T, tok: &str, items: Vec<SyncItem>) -> SyncPushed {
    let r = push(t, tok, items).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

async fn pull(t: &T, tok: &str, since: u64, limit: u32) -> SyncPage {
    let r = t
        .get(&format!("/sync?since={since}&limit={limit}"), Some(tok))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

/// Everything after `since`, following `more`.
async fn pull_all(t: &T, tok: &str, mut since: u64) -> (Vec<SyncItem>, u64) {
    let mut all = Vec::new();
    loop {
        let p = pull(t, tok, since, 1000).await;
        all.extend(p.items);
        since = p.cursor;
        if !p.more {
            return (all, since);
        }
    }
}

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

fn note(text: &str) -> Note {
    Note::new(
        Target::Net {
            net: "PP3V3_S5".into(),
        },
        text,
    )
}

#[tokio::test]
async fn records_round_trip_and_merge() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;

    let n = note("shorted to ground, replaced C7410");
    let s = ReadingSet::new("Known-good", SetKind::Reference);
    let r = Reading::new(s.id, n.target.clone(), Quantity::Diode, 0.412);
    let p = push_ok(
        &t,
        &a,
        vec![
            item(SyncRecord::Note(n.clone())),
            item(SyncRecord::Set(s.clone())),
            item(SyncRecord::Reading(r.clone())),
        ],
    )
    .await;
    assert_eq!(p.stored, 3);
    assert!(p.used > 0 && p.quota == 50 << 20, "{p:?}");

    // A second computer starts from nothing and gets all three.
    let (got, cursor) = pull_all(&t, &a, 0).await;
    assert_eq!(got.len(), 3);
    assert!(got.contains(&item(SyncRecord::Note(n.clone()))));
    assert!(got.contains(&item(SyncRecord::Reading(r.clone()))));
    assert!(pull(&t, &a, cursor, 100).await.items.is_empty());

    // The same push again changes nothing; an older copy is ignored.
    assert_eq!(
        push_ok(&t, &a, vec![item(SyncRecord::Note(n.clone()))])
            .await
            .stored,
        0
    );
    let mut old = n.clone();
    old.text = "stale".into();
    old.meta.updated_ms -= 1000;
    assert_eq!(
        push_ok(&t, &a, vec![item(SyncRecord::Note(old))])
            .await
            .stored,
        0
    );
    assert!(pull(&t, &a, cursor, 100).await.items.is_empty());

    // An edit and a delete travel; only they come back after the cursor.
    let mut edited = n.clone();
    edited.text = "replaced C7410 and U7400".into();
    edited.meta.touch();
    let mut gone = r.clone();
    gone.meta.delete();
    push_ok(
        &t,
        &a,
        vec![
            item(SyncRecord::Note(edited.clone())),
            item(SyncRecord::Reading(gone.clone())),
        ],
    )
    .await;
    let (got, cursor2) = pull_all(&t, &a, cursor).await;
    assert_eq!(
        got,
        [
            item(SyncRecord::Note(edited)),
            item(SyncRecord::Reading(gone.clone()))
        ]
    );
    assert!(cursor2 > cursor);

    // The deleted reading does not come back from an old copy.
    assert_eq!(
        push_ok(&t, &a, vec![item(SyncRecord::Reading(r))])
            .await
            .stored,
        0
    );
    let (got, _) = pull_all(&t, &a, 0).await;
    assert!(got.contains(&item(SyncRecord::Reading(gone))));

    // A record id can't change kind.
    let mut odd = ReadingSet::new("odd", SetKind::Repair);
    odd.id = n.id;
    odd.meta.updated_ms += 10_000;
    let res = push(&t, &a, vec![item(SyncRecord::Set(odd))]).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // /me reports the space used.
    let me = t.get("/me", Some(&a)).await.json();
    assert!(me["private_notes_used"].as_u64().unwrap() > 0);
    assert_eq!(me["private_notes_quota"], 50 << 20);
}

#[tokio::test]
async fn records_are_private_to_their_owner() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;
    let (_, b) = t.user(&admin, "ben", "reader").await;
    let n = note("Ana's note");
    push_ok(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    assert!(pull_all(&t, &b, 0).await.0.is_empty());

    // Ben pushing the same id (newer) makes his own copy, not a change to
    // Ana's.
    let mut hijack = n.clone();
    hijack.text = "Ben was here".into();
    hijack.meta.touch();
    push_ok(&t, &b, vec![item(SyncRecord::Note(hijack.clone()))]).await;
    assert_eq!(pull_all(&t, &a, 0).await.0, [item(SyncRecord::Note(n))]);
    assert_eq!(
        pull_all(&t, &b, 0).await.0,
        [item(SyncRecord::Note(hijack))]
    );

    // Not signed in: refused.
    assert_eq!(
        t.get("/sync?since=0", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let body = serde_json::to_value(SyncPush::default()).unwrap();
    assert_eq!(
        t.call(Method::POST, "/sync", None, Some(body)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn pages_follow_the_cursor() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;
    let notes: Vec<Note> = (0..7).map(|i| note(&format!("note {i}"))).collect();
    push_ok(
        &t,
        &a,
        notes
            .iter()
            .cloned()
            .map(SyncRecord::Note)
            .map(item)
            .collect(),
    )
    .await;
    let mut since = 0;
    let mut seen = Vec::new();
    for _ in 0..10 {
        let p = pull(&t, &a, since, 3).await;
        assert!(p.items.len() <= 3);
        seen.extend(p.items);
        since = p.cursor;
        if !p.more {
            break;
        }
    }
    assert_eq!(seen.len(), 7);
    for n in notes {
        assert!(seen.contains(&item(SyncRecord::Note(n))));
    }
}

#[tokio::test]
async fn photos_must_be_uploaded_first() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "uploader").await;
    let (_, b) = t.user(&admin, "ben", "uploader").await;
    let jpeg = b"not really a jpeg, but a photo";
    let mut n = note("see photo");
    n.photos.push(Photo {
        blob: BlobHash::of(jpeg),
        name: "u7400.jpg".into(),
    });
    let r = push(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.json());
    assert!(r.json()["message"]
        .as_str()
        .unwrap()
        .contains("upload it first"));

    // Someone else's private photo is not enough.
    assert!(t.put_blob(Some(&b), jpeg, true).await.status.is_success());
    let r = push(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    assert!(t.put_blob(Some(&a), jpeg, true).await.status.is_success());
    assert_eq!(
        push_ok(&t, &a, vec![item(SyncRecord::Note(n))])
            .await
            .stored,
        1
    );
}

#[tokio::test]
async fn limits_and_switches() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;
    set(&t, &admin, json!({"private_notes_quota": 3000})).await;

    let big = note(&"x".repeat(2000));
    push_ok(&t, &a, vec![item(SyncRecord::Note(big.clone()))]).await;
    let r = push(
        &t,
        &a,
        vec![item(SyncRecord::Note(note(&"y".repeat(2000))))],
    )
    .await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.json());
    // Deleting always works, and frees the space.
    let mut gone = big;
    gone.text.clear();
    gone.meta.delete();
    push_ok(&t, &a, vec![item(SyncRecord::Note(gone))]).await;
    push_ok(
        &t,
        &a,
        vec![item(SyncRecord::Note(note(&"y".repeat(2000))))],
    )
    .await;

    // One huge record is refused whatever the limit.
    let r = push(
        &t,
        &a,
        vec![item(SyncRecord::Note(note(&"z".repeat(70_000))))],
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);

    // Times past year 9999 are refused.
    let mut future = note("from the future");
    future.meta.updated_ms = u64::MAX;
    let r = push(&t, &a, vec![item(SyncRecord::Note(future))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Switched off: nothing in or out.
    set(&t, &admin, json!({"private_notes_enabled": false})).await;
    assert_eq!(
        t.get("/sync?since=0", Some(&a)).await.status,
        StatusCode::FORBIDDEN
    );
    let r = push(&t, &a, vec![item(SyncRecord::Note(note("x")))]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn plugin_data_on_notes_is_kept_and_capped() {
    use freebv_api::freebv_proto::MAX_EXT_BYTES;
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;

    let mut n = note("probe log");
    n.set_ext("probe", "last/volts", Some(json!({"v": 1.8, "at": [1, 2]})))
        .unwrap();
    push_ok(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    let (got, _) = pull_all(&t, &a, 0).await;
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].record,
        SyncRecord::Note(n.clone()),
        "ext kept as sent"
    );

    // Over the cap: refused, and the stored copy is untouched.
    let mut big = n.clone();
    big.ext
        .insert("plugin:probe/big".into(), json!("x".repeat(MAX_EXT_BYTES)));
    big.meta.touch();
    let r = push(&t, &a, vec![item(SyncRecord::Note(big))]).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{:?}", r.json());

    // Keys must be plugin:<id>/<key>.
    for key in ["probe/x", "plugin:Bad/x", "plugin:probe", "plugin:probe/"] {
        let mut bad = n.clone();
        bad.ext.insert(key.into(), json!(1));
        bad.meta.touch();
        let r = push(&t, &a, vec![item(SyncRecord::Note(bad))]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{key}");
    }
    let (got, _) = pull_all(&t, &a, 0).await;
    assert_eq!(got[0].record, SyncRecord::Note(n));
}

/// Sizes are bytes everywhere: notes in Cyrillic take two bytes a letter.
#[tokio::test]
async fn notes_in_other_alphabets_are_counted_right() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, a) = t.user(&admin, "ana", "reader").await;
    let body = |n: &Note| serde_json::to_string(n).unwrap().len() as u64;
    let mut n = note(&"Замінив конденсатор. ".repeat(100));
    let p = push_ok(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    assert_eq!(p.used, body(&n));
    let me = t.get("/me", Some(&a)).await.json();
    assert_eq!(me["private_notes_used"], body(&n));
    // Making it shorter is always possible.
    n.text = "Готово".into();
    n.meta.updated_ms += 1000;
    let p = push_ok(&t, &a, vec![item(SyncRecord::Note(n.clone()))]).await;
    assert_eq!((p.stored, p.used), (1, body(&n)));
}
