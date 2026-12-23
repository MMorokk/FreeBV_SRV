//! Submissions: staging, review, publishing, and who may see what.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::device::{Device, DeviceFile, DeviceInfo, FileKind, Licence, Visibility};
use freebv_api::freebv_proto::{Note, Photo, Target};
use freebv_api::search::{NoteHit, NoteResults};
use freebv_api::submission::{
    DeviceRecords, Submission, SubmissionList, SubmissionState, SubmitRequest,
};
use freebv_api::sync::{SyncItem, SyncRecord};
use freebv_api::BlobHash;
use serde_json::{json, Value};

struct S {
    t: T,
    admin: String,
    moder: String,
    ana: String,
    ana_id: String,
    bob: String,
}

async fn setup() -> S {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, moder) = t.user(&admin, "mod1", "moderator").await;
    let (ana_id, ana) = t.user(&admin, "ana", "reader").await;
    let (_, bob) = t.user(&admin, "bob", "reader").await;
    S {
        t,
        admin,
        moder,
        ana,
        ana_id,
        bob,
    }
}

async fn stage(t: &T, tok: &str, data: &[u8]) -> common::Reply {
    let h = BlobHash::of(data).to_string();
    let mut b = axum::http::Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/blobs/{h}?staged=true"));
    b = b.header("authorization", format!("Bearer {tok}"));
    t.send(b.body(axum::body::Body::from(data.to_vec())).unwrap())
        .await
}

async fn stage_ok(t: &T, tok: &str, data: &[u8]) {
    let r = stage(t, tok, data).await;
    assert!(r.status.is_success(), "{:?}", r.json());
}

fn file(data: &[u8], name: &str, kind: FileKind, licence: Licence) -> DeviceFile {
    DeviceFile {
        blob: BlobHash::of(data),
        name: name.into(),
        size: 1,
        kind,
        licence,
        label: String::new(),
    }
}

const BOARD: &[u8] = b"board file of the A2338";
const PDF: &[u8] = b"%PDF schematic of the A2338";
const PHOTO: &[u8] = b"jpeg of a burnt cap";

fn request(records: Vec<SyncItem>) -> SubmitRequest {
    let mut d = Device::new("MacBook A2338");
    d.board_number = "820-02020".into();
    d.files.push(file(
        BOARD,
        "a2338.brd",
        FileKind::Boardview,
        Licence::Unknown,
    ));
    d.files.push(file(
        PDF,
        "schematic.pdf",
        FileKind::Schematic,
        Licence::Unknown,
    ));
    SubmitRequest {
        target: None,
        device: d,
        records,
        message: "from my bench".into(),
    }
}

fn note_item(photo: bool) -> SyncItem {
    let mut n = Note::new(
        Target::Net {
            net: "PP3V3_S5".into(),
        },
        "C7020 shorts to ground #replaced",
    );
    if photo {
        n.photos.push(Photo {
            blob: BlobHash::of(PHOTO),
            name: "cap.jpg".into(),
        });
    }
    SyncItem {
        board: BlobHash::of(BOARD),
        record: SyncRecord::Note(n),
    }
}

async fn submit(t: &T, tok: &str, req: &SubmitRequest) -> common::Reply {
    t.call(
        Method::POST,
        "/submissions",
        Some(tok),
        Some(serde_json::to_value(req).unwrap()),
    )
    .await
}

async fn submit_ok(t: &T, tok: &str, req: &SubmitRequest) -> Submission {
    let r = submit(t, tok, req).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

async fn review(t: &T, tok: &str, id: &str, action: &str, msg: &str) -> common::Reply {
    t.call(
        Method::POST,
        &format!("/submissions/{id}/review"),
        Some(tok),
        Some(json!({"action": action, "message": msg})),
    )
    .await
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

async fn stage_all(s: &S) {
    for d in [BOARD, PDF, PHOTO] {
        stage_ok(&s.t, &s.ana, d).await;
    }
}

#[tokio::test]
async fn reader_submits_moderator_publishes() {
    let s = setup().await;
    let t = &s.t;
    // A reader can't upload normally, but can stage.
    assert_eq!(
        t.put_blob(Some(&s.ana), BOARD, false).await.status,
        StatusCode::FORBIDDEN
    );
    stage_all(&s).await;
    let note = note_item(true);
    let sub = submit_ok(t, &s.ana, &request(vec![note.clone()])).await;
    assert_eq!(sub.state, SubmissionState::Pending);
    assert_eq!(sub.submitter, "ana");
    assert_eq!(sub.device.files[0].size, BOARD.len() as u64, "server sizes");
    let id = sub.id.to_string();

    // Nobody else sees it or its files; reviewers do.
    assert_eq!(
        t.get(&format!("/submissions/{id}"), Some(&s.bob))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let bob_list: SubmissionList =
        serde_json::from_slice(&t.get("/submissions", Some(&s.bob)).await.body).unwrap();
    assert!(bob_list.submissions.is_empty());
    assert_eq!(bob_list.pending, None, "only reviewers get the count");
    let h = BlobHash::of(BOARD);
    for q in ["".to_owned(), format!("?submission={id}")] {
        let r = t.get(&format!("/blobs/{h}{q}"), Some(&s.bob)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "bob {q}");
    }
    let queue: SubmissionList = serde_json::from_slice(
        &t.get("/submissions?state=pending", Some(&s.moder))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(queue.pending, Some(1));
    assert_eq!(queue.submissions[0].files, 2);
    assert_eq!(queue.submissions[0].records, 1);
    let r = t
        .get(&format!("/blobs/{h}?submission={id}"), Some(&s.moder))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.get(&format!("/blobs/{h}"), Some(&s.moder)).await.status,
        StatusCode::NOT_FOUND,
        "the submission is what grants access"
    );

    // Readers can't review, and changes need a message.
    assert_eq!(
        review(t, &s.bob, &id, "approve", "").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        review(t, &s.moder, &id, "request_changes", " ")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let r = review(t, &s.moder, &id, "request_changes", "add the board number").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert_eq!(r.json()["state"], "changes_requested");
    // Only pending ones can be approved.
    assert_eq!(
        review(t, &s.moder, &id, "approve", "").await.status,
        StatusCode::BAD_REQUEST
    );
    // The sender changes it; it is pending again.
    let mut again = request(vec![note.clone()]);
    again.device.brand = "Apple".into();
    let r = t
        .call(
            Method::PUT,
            &format!("/submissions/{id}"),
            Some(&s.ana),
            Some(serde_json::to_value(&again).unwrap()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert_eq!(r.json()["state"], "pending");
    assert_eq!(r.json()["review_message"], "add the board number");

    let r = review(t, &s.moder, &id, "approve", "thanks!").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let done: Submission = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(done.state, SubmissionState::Approved);
    assert_eq!(done.reviewer, "mod1");
    let dev = done.published.unwrap();

    // Public, credited, with its public note; bob can read it all now.
    let info: DeviceInfo =
        serde_json::from_slice(&t.get(&format!("/devices/{dev}"), Some(&s.bob)).await.body)
            .unwrap();
    assert_eq!(info.visibility, Visibility::Public);
    assert_eq!(info.owner, "ana");
    assert_eq!(info.device.brand, "Apple");
    assert_eq!(info.contributors.len(), 1);
    assert_eq!(info.contributors[0].username, "ana");
    assert_eq!(info.public_records, 1);
    assert!(!info.can_edit);
    let recs: DeviceRecords = serde_json::from_slice(
        &t.get(&format!("/devices/{dev}/records"), Some(&s.bob))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(recs.records.len(), 1);
    assert_eq!(recs.records[0].author, "ana");
    assert_eq!(recs.records[0].item, note, "published as sent");
    for d in [BOARD, PHOTO] {
        let r = t
            .get(&format!("/blobs/{}", BlobHash::of(d)), Some(&s.bob))
            .await;
        assert_eq!(r.status, StatusCode::OK, "published file or photo");
    }
    // The submission can't be decided twice.
    assert_eq!(
        review(t, &s.moder, &id, "reject", "no").await.status,
        StatusCode::BAD_REQUEST
    );
    // Moderators remove a public note.
    let rid = recs.records[0].item.record.id();
    let path = format!("/devices/{dev}/records/{rid}");
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&s.bob), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&s.moder), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let _ = &s.admin;
}

#[tokio::test]
async fn additions_to_an_existing_device_merge() {
    let s = setup().await;
    let t = &s.t;
    stage_all(&s).await;
    let mut first = request(Vec::new());
    first.device.files.truncate(1);
    let sub = submit_ok(t, &s.ana, &first).await;
    let r = review(t, &s.moder, &sub.id.to_string(), "approve", "").await;
    let dev = r.json()["published"].as_str().unwrap().to_owned();

    // Bob adds the schematic and a note on the board already there.
    stage_ok(t, &s.bob, PDF).await;
    let mut add = Device::new("ignored name");
    add.brand = "Apple".into();
    add.files.push(file(
        PDF,
        "schematic.pdf",
        FileKind::Schematic,
        Licence::Unknown,
    ));
    let req = SubmitRequest {
        target: Some(dev.parse().unwrap()),
        device: add,
        records: vec![note_item(false)],
        message: String::new(),
    };
    let sub = submit_ok(t, &s.bob, &req).await;
    assert_eq!(sub.target_name, "MacBook A2338");
    let r = review(t, &s.moder, &sub.id.to_string(), "approve", "").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert_eq!(r.json()["published"], dev.as_str());
    let info: DeviceInfo =
        serde_json::from_slice(&t.get(&format!("/devices/{dev}"), Some(&s.ana)).await.body)
            .unwrap();
    assert_eq!(info.device.name, "MacBook A2338");
    assert_eq!(info.device.brand, "Apple");
    assert_eq!(info.device.files.len(), 2);
    assert_eq!(info.owner, "ana", "the owner stays");
    let names: Vec<_> = info
        .contributors
        .iter()
        .map(|c| c.username.as_str())
        .collect();
    assert_eq!(names, ["ana", "bob"]);

    // A note whose board is not in the device is refused.
    let mut bad = req.clone();
    bad.records[0].board = BlobHash::of(b"some other board");
    assert_eq!(
        submit(t, &s.bob, &bad).await.status,
        StatusCode::BAD_REQUEST
    );
    // Private devices don't take submissions (and don't exist to readers).
    let mut stray = req;
    stray.target = Some(freebv_api::device::Id::new());
    assert_eq!(
        submit(t, &s.bob, &stray).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn reject_withdraw_and_staged_files() {
    let s = setup().await;
    let t = &s.t;
    stage_all(&s).await;
    let missing = |tok: String| async move {
        let r = t
            .call(
                Method::POST,
                "/blobs/missing",
                Some(&tok),
                Some(json!({"hashes": [BlobHash::of(BOARD)]})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        r.json()["missing"].as_array().unwrap().len()
    };
    assert_eq!(missing(s.ana.clone()).await, 0, "staged: readable by ana");
    assert_eq!(missing(s.bob.clone()).await, 1);

    let sub = submit_ok(t, &s.ana, &request(Vec::new())).await;
    let id = sub.id.to_string();
    let r = review(t, &s.moder, &id, "reject", "not a real board").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert_eq!(r.json()["state"], "rejected");
    assert_eq!(missing(s.ana.clone()).await, 1, "staged refs dropped");
    // Still listed for the sender with the reason; can't be withdrawn now.
    let mine: SubmissionList =
        serde_json::from_slice(&t.get("/submissions?mine=true", Some(&s.ana)).await.body).unwrap();
    assert_eq!(mine.submissions[0].state, SubmissionState::Rejected);
    assert_eq!(
        t.call(
            Method::DELETE,
            &format!("/submissions/{id}"),
            Some(&s.ana),
            None
        )
        .await
        .status,
        StatusCode::CONFLICT
    );

    // Housekeeping removes it once it is older than the setting.
    assert_eq!(
        freebv_srv::submissions::housekeeping(&t.state)
            .await
            .unwrap(),
        0
    );
    t.state
        .db
        .run(|c| {
            c.execute("UPDATE submissions SET updated = updated - 31 * 86400", [])?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        freebv_srv::submissions::housekeeping(&t.state)
            .await
            .unwrap(),
        1
    );

    // Withdraw an open one.
    stage_all(&s).await;
    let sub = submit_ok(t, &s.ana, &request(Vec::new())).await;
    let path = format!("/submissions/{}", sub.id);
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&s.bob), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&s.moder), None)
            .await
            .status,
        StatusCode::FORBIDDEN,
        "reviewers decide, they don't withdraw"
    );
    assert_eq!(
        t.call(Method::DELETE, &path, Some(&s.ana), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(missing(s.ana.clone()).await, 1);
}

#[tokio::test]
async fn limits_licences_and_trusted_users() {
    let s = setup().await;
    let t = &s.t;
    // Staging space.
    set(t, &s.admin, json!({"submission_space": 40})).await;
    stage_ok(t, &s.ana, BOARD).await;
    let r = stage(t, &s.ana, PDF).await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.json());
    set(
        t,
        &s.admin,
        json!({"submission_space": 1 << 30, "open_submissions_per_user": 1,
               "allowed_content": "open_licences_only"}),
    )
    .await;
    stage_all(&s).await;

    // Licence filter.
    let r = submit(t, &s.ana, &request(Vec::new())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
    let mut open = request(Vec::new());
    for f in &mut open.device.files {
        f.licence = Licence::CcBySa;
    }
    submit_ok(t, &s.ana, &open).await;
    // Open submissions per person.
    let r = submit(t, &s.ana, &open).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{:?}", r.json());

    // Trusted users publish straight away, and the bonus is granted.
    set(t, &s.admin, json!({"submission_bonus": 1000})).await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{}", s.ana_id),
            Some(&s.moder),
            Some(json!({"trusted": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let before = t.get("/me", Some(&s.ana)).await.json()["private_files_quota"]
        .as_u64()
        .unwrap();
    let mut second = open.clone();
    second.device.id = freebv_api::device::Id::new();
    set(t, &s.admin, json!({"open_submissions_per_user": 5})).await;
    let sub = submit_ok(t, &s.ana, &second).await;
    assert_eq!(sub.state, SubmissionState::Approved);
    assert!(sub.published.is_some());
    let after = t.get("/me", Some(&s.ana)).await.json()["private_files_quota"]
        .as_u64()
        .unwrap();
    assert_eq!(after, before + 1000);
}

async fn guest(t: &T) -> common::Reply {
    t.call(Method::POST, "/auth/guest", None, Some(json!({})))
        .await
}

#[tokio::test]
async fn guests_submit_when_the_server_allows() {
    let s = setup().await;
    let t = &s.t;
    // Off by default, and only on public servers.
    assert_eq!(guest(t).await.status, StatusCode::FORBIDDEN);
    set(t, &s.admin, json!({"guest_submissions": true})).await;
    assert_eq!(
        guest(t).await.status,
        StatusCode::FORBIDDEN,
        "private server"
    );
    assert!(!t.get("/info", None).await.json()["guest_submissions"]
        .as_bool()
        .unwrap());
    set(t, &s.admin, json!({"join_mode": "public_open"})).await;
    assert!(t.get("/info", None).await.json()["guest_submissions"]
        .as_bool()
        .unwrap());

    let r = guest(t).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let g = r.json()["token"].as_str().unwrap().to_owned();
    let name = r.json()["user"]["username"].as_str().unwrap().to_owned();
    assert!(name.starts_with("guest-"), "{name}");
    assert_eq!(r.json()["user"]["permissions"], json!(["content.submit"]));

    // A guest can only submit: no private files, no notes sync, no invites.
    assert_eq!(
        t.put_blob(Some(&g), b"private?", true).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        t.call(Method::POST, "/invites", Some(&g), Some(json!({})))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    for d in [BOARD, PDF] {
        stage_ok(t, &g, d).await;
    }
    let sub = submit_ok(t, &g, &request(Vec::new())).await;
    assert_eq!(sub.submitter, name);
    // The guest sees their own submission; moderators review it as usual.
    let mine: SubmissionList =
        serde_json::from_slice(&t.get("/submissions?mine=true", Some(&g)).await.body).unwrap();
    assert_eq!(mine.submissions.len(), 1);
    let r = review(t, &s.moder, &sub.id.to_string(), "approve", "thanks").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());

    // Guests aren't people to manage, and can't sign in again.
    let people = t.get("/admin/users", Some(&s.admin)).await.json();
    assert!(!people
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["username"] == name.as_str()));
    let r = t
        .call(
            Method::POST,
            "/auth/login",
            None,
            Some(json!({"username": name, "password": "!guest"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // At most a few waiting at once.
    let g2 = guest(t).await.json()["token"].as_str().unwrap().to_owned();
    for d in [BOARD, PDF] {
        stage_ok(t, &g2, d).await;
    }
    for i in 0..3 {
        let mut req = request(Vec::new());
        req.device.name = format!("Board {i}");
        submit_ok(t, &g2, &req).await;
    }
    assert_eq!(
        submit(t, &g2, &request(Vec::new())).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Idle guests with nothing waiting go away after a week.
    t.state
        .db
        .run(|c| {
            c.execute_batch(
                "UPDATE users SET created = created - 700000 WHERE role = 'guest';
                 UPDATE sessions SET last_used = last_used - 700000;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let n = freebv_srv::submissions::housekeeping(&t.state)
        .await
        .unwrap();
    assert_eq!(
        n, 1,
        "the first guest goes, the second still has waiting ones"
    );
    assert_eq!(
        t.get("/me", Some(&g)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_review_only_counts_for_the_version_that_was_read() {
    let s = setup().await;
    stage_ok(&s.t, &s.ana, BOARD).await;
    stage_ok(&s.t, &s.ana, PDF).await;
    let read = submit_ok(&s.t, &s.ana, &request(vec![])).await;
    let mut other = request(vec![]);
    other.device.name = "Something else entirely".into();
    let r =
        s.t.call(
            Method::PUT,
            &format!("/submissions/{}", read.id),
            Some(&s.ana),
            Some(serde_json::to_value(&other).unwrap()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let now: Submission = serde_json::from_slice(&r.body).unwrap();

    let approve = |seen: i64| json!({"action": "approve", "updated": seen});
    let path = format!("/submissions/{}/review", read.id);
    let r =
        s.t.call(
            Method::POST,
            &path,
            Some(&s.moder),
            Some(approve(read.updated)),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.json());
    let r =
        s.t.call(
            Method::POST,
            &path,
            Some(&s.moder),
            Some(approve(now.updated)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
}

// ---- community notes search ------------------------------------------------

async fn notes(t: &T, tok: Option<&str>, q: &str) -> Vec<NoteHit> {
    while freebv_srv::jobs::index_pending(&t.state, 8).await.unwrap() > 0 {}
    let r = t.get(&format!("/search/notes?{q}"), tok).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    serde_json::from_slice::<NoteResults>(&r.body)
        .unwrap()
        .notes
}

#[tokio::test]
async fn community_notes_are_found_once_public_and_only_while_public() {
    let s = setup().await;
    let t = &s.t;
    stage_all(&s).await;
    // Notes ana syncs for herself never show up, not even to her.
    let mine = SyncItem {
        board: BlobHash::of(BOARD),
        record: SyncRecord::Note(Note::new(Target::part("C7020"), "my secret C7020 trick")),
    };
    let r = t
        .call(
            Method::POST,
            "/sync",
            Some(&s.ana),
            Some(json!({"items": [mine]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert!(notes(t, Some(&s.ana), "q=c7020").await.is_empty());

    // Nor do notes still waiting for review.
    let item = note_item(true);
    let sub = submit_ok(t, &s.ana, &request(vec![item.clone()])).await;
    assert!(notes(t, Some(&s.moder), "q=c7020").await.is_empty());

    let r = review(t, &s.moder, &sub.id.to_string(), "approve", "").await;
    let dev = r.json()["published"].as_str().unwrap().to_owned();
    let hits = notes(t, Some(&s.bob), "q=why+does+C7020+short").await;
    assert_eq!(hits.len(), 1);
    let h = &hits[0];
    assert_eq!(h.text, "C7020 shorts to ground #replaced");
    assert_eq!((h.author.as_str(), h.photos), ("ana", 1));
    assert_eq!(h.device_name, "MacBook A2338");
    assert_eq!(h.board_number, "820-02020");
    assert_eq!(h.target.label(), "PP3V3_S5");
    assert!(!h.same_board);
    let board = BlobHash::of(BOARD);
    let hits = notes(t, Some(&s.bob), &format!("board={board}&board_only=true")).await;
    assert!(hits.len() == 1 && hits[0].same_board);
    let other = BlobHash::of(b"another board");
    let q = format!("q=c7020&board={other}&board_only=true");
    assert!(notes(t, Some(&s.bob), &q).await.is_empty());

    // Not signed in, on a server people must sign in to.
    let r = t.get("/search/notes?q=c7020", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // The device goes private: its notes go at once, for everyone, even
    // before the index catches up.
    for v in ["private", "unlisted"] {
        {
            let c = t.state.db.conn().unwrap();
            c.execute("UPDATE devices SET visibility = ?1", [v])
                .unwrap();
            freebv_srv::db::queue_device_id(&c, &dev).unwrap();
        }
        let r = t.get("/search/notes?q=c7020", Some(&s.bob)).await;
        assert_eq!(r.json()["notes"], json!([]), "{v}, index behind");
        for who in [&s.ana, &s.bob, &s.admin] {
            assert!(notes(t, Some(who), "q=c7020").await.is_empty(), "{v}");
        }
    }
    let direct = t.state.search.notes("c7020", None, false, 10).unwrap();
    assert!(direct.is_empty(), "not in the index either");
}

#[tokio::test]
async fn a_removed_community_note_is_not_found() {
    let s = setup().await;
    let t = &s.t;
    stage_all(&s).await;
    let item = note_item(false);
    let sub = submit_ok(t, &s.ana, &request(vec![item.clone()])).await;
    let r = review(t, &s.moder, &sub.id.to_string(), "approve", "").await;
    let dev = r.json()["published"].as_str().unwrap().to_owned();
    assert_eq!(notes(t, Some(&s.bob), "q=c7020").await.len(), 1);
    let path = format!("/devices/{dev}/records/{}", item.record.id());
    let r = t.call(Method::DELETE, &path, Some(&s.moder), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = t.get("/search/notes?q=c7020", Some(&s.bob)).await;
    assert_eq!(r.json()["notes"], json!([]));
    assert!(notes(t, Some(&s.bob), "q=c7020").await.is_empty());
    let direct = t.state.search.notes("c7020", None, false, 10).unwrap();
    assert!(direct.is_empty());
}

/// Someone who may only submit can still open the files they sent, also on
/// a public server that is closed to people who are not signed in.
#[tokio::test]
async fn guests_can_open_their_own_files() {
    let s = setup().await;
    let t = &s.t;
    set(
        t,
        &s.admin,
        json!({"guest_submissions": true, "join_mode": "public_open", "anonymous_read": false}),
    )
    .await;
    let r = guest(t).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let g = r.json()["token"].as_str().unwrap().to_owned();
    for f in [BOARD, PDF] {
        stage_ok(t, &g, f).await;
    }
    let sub = submit_ok(t, &g, &request(Vec::new())).await;
    let path = format!("/blobs/{}?submission={}", BlobHash::of(BOARD), sub.id);
    assert_eq!(t.get(&path, Some(&g)).await.body, BOARD);
    // Nobody else, and nothing without naming the submission.
    let other = guest(t).await.json()["token"].as_str().unwrap().to_owned();
    for tok in [Some(other.as_str()), None] {
        assert_eq!(t.get(&path, tok).await.status, StatusCode::NOT_FOUND);
    }
    let bare = format!("/blobs/{}", BlobHash::of(BOARD));
    assert_eq!(t.get(&bare, Some(&g)).await.status, StatusCode::NOT_FOUND);
}
