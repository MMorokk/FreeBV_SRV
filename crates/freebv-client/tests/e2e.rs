//! The client against a real server over TLS.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use freebv_api::admin::CreateUser;
use freebv_api::join::{CreateInvite, JoinState, SignupRequest, SignupResult};
use freebv_client::{probe, Client, ClientError, Trust};
use freebv_srv::app::{router, AppState};
use freebv_srv::config::TlsConfig;
use freebv_srv::db::Db;
use freebv_srv::storage::Storage;

struct Server {
    addr: String,
    fingerprint: String,
    setup_token: String,
    state: AppState,
    _dir: tempfile::TempDir,
}

fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let tls = freebv_srv::tls::load(&TlsConfig::default(), dir.path()).unwrap();
    let db = Db::memory().unwrap();
    let setup_token = freebv_srv::setup::ensure_token(&db.conn().unwrap())
        .unwrap()
        .unwrap();
    let storage = Storage::with_store(
        Arc::new(object_store::memory::InMemory::new()),
        dir.path().join("tmp"),
    )
    .unwrap();
    let state = AppState::new(db, storage);
    let ai = state.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let cfg = tls.config.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            freebv_srv::serve::serve(l, cfg, router(state), std::future::pending())
                .await
                .unwrap();
        });
    });
    let addr = rx.recv().unwrap();
    Server {
        addr: addr.to_string(),
        fingerprint: tls.fingerprint,
        setup_token,
        state: ai,
        _dir: dir,
    }
}

#[test]
fn probe_pin_setup_upload_download() {
    let s = start();
    let p = probe(&s.addr).unwrap();
    assert_eq!(p.fingerprint, s.fingerprint);
    assert!(!p.publicly_trusted);
    assert!(p.info.needs_setup);

    // The system CAs don't know a self-signed server.
    let sys = Client::new(&s.addr, Trust::System).unwrap();
    assert!(sys.info().is_err());

    let mut c = Client::new(&s.addr, Trust::Pinned(p.fingerprint.to_lowercase())).unwrap();
    let me = c
        .setup(&s.setup_token, "morok", "correct horse battery")
        .unwrap();
    assert_eq!(me.role, "admin");
    // Admin work needs two-factor sign-in.
    let e = c.settings().unwrap_err();
    assert_eq!(e.code(), Some(freebv_api::ErrorCode::TwoFactorRequired));
    let tf = c.two_factor_begin("correct horse battery").unwrap();
    assert!(tf.otpauth_url.starts_with("otpauth://totp/"));
    let secret = freebv_srv::totp::unbase32(&tf.secret).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    c.two_factor_enable(&format!(
        "{:06}",
        freebv_srv::totp::code_at(&secret, now / 30)
    ))
    .unwrap();
    assert!(c.me().unwrap().two_factor);

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("board.brd");
    let text: String = (0..50_000)
        .map(|i| format!("PART U{i} NET PP3V3_S5\n"))
        .collect();
    std::fs::write(&src, &text).unwrap();
    let stored = c.upload_file(&src, false).unwrap();
    assert_eq!(stored.size, text.len() as u64);
    // A second upload of the same file sends nothing.
    assert_eq!(c.upload_file(&src, false).unwrap(), stored);
    assert!(c.missing(&[stored.hash]).unwrap().is_empty());

    let out = dir.path().join("copy.brd");
    assert_eq!(
        c.download(&stored.hash, &out, 10 << 20).unwrap(),
        text.len() as u64
    );
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
    let small = dir.path().join("small.brd");
    assert!(matches!(
        c.download(&stored.hash, &small, 1000),
        Err(ClientError::TooLarge(1000))
    ));
    assert!(
        !small.exists(),
        "nothing is left behind when a download fails"
    );

    // Tiny files go up uncompressed.
    let tiny = dir.path().join("tiny.txt");
    std::fs::write(&tiny, "hi").unwrap();
    c.upload_file(&tiny, true).unwrap();
    assert_eq!(c.me().unwrap().private_files_used, 2);

    // Admin calls.
    let u = c
        .create_user(&CreateUser {
            username: "bench2".into(),
            password: "another long password".into(),
            role: None,
        })
        .unwrap();
    assert_eq!(u.role, "reader");
    let mut st = c.settings().unwrap();
    st.name = "Shop".into();
    c.set_settings(&st).unwrap();
    assert_eq!(c.info().unwrap().name, "Shop");
    assert!(c
        .audit(None, 50)
        .unwrap()
        .iter()
        .any(|e| e.action == "user.create"));

    // Storage: status and a check of a folder (moves are tested in the
    // server's own tests).
    let stg = c.storage().unwrap();
    assert_eq!(stg.blobs, 2);
    c.storage_test(&freebv_api::storage::StorageTarget::Local {
        folder: "blobs-check".into(),
    })
    .unwrap();

    // Devices: add one with the uploaded board, find it, fetch it, change
    // it, download its file through it, delete it.
    {
        use freebv_api::device::{
            Device, DeviceFile, DeviceQuery, FileKind, Licence, SaveDevice, Visibility,
        };
        let mut d = Device::new("Test laptop");
        d.board_number = "820-00000".into();
        d.files.push(DeviceFile {
            blob: stored.hash,
            name: "board.brd".into(),
            size: 0,
            kind: FileKind::Boardview,
            licence: Licence::OwnWork,
            label: "rev 1".into(),
        });
        let mut save = SaveDevice {
            device: d,
            visibility: Visibility::Unlisted,
        };
        let made = c.create_device(&save).unwrap();
        assert_eq!(made.device.files[0].size, stored.size);
        let found = c
            .devices(&DeviceQuery {
                q: Some("820-00000".into()),
                mine: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(found.devices.len(), 1);
        assert_eq!(found.devices[0].boardviews, 1);
        assert_eq!(
            c.device(&save.device.id).unwrap().device.name,
            "Test laptop"
        );
        save.device.name = "Test laptop 2".into();
        save.visibility = Visibility::Public;
        assert!(c.update_device(&save).unwrap().can_edit);
        let via = dir.path().join("via-device.brd");
        c.download_from(&stored.hash, Some(&save.device.id), &via, 10 << 20)
            .unwrap();
        assert_eq!(std::fs::read(&via).unwrap(), std::fs::read(&src).unwrap());
        c.delete_device(&save.device.id).unwrap();
        assert!(c.device(&save.device.id).is_err());
    }

    // Invites and join requests.
    assert!(c.info().unwrap().join_questions.is_empty());
    st.join_mode = freebv_api::settings::JoinMode::PublicWithApproval;
    st.join_questions = vec![freebv_api::settings::JoinQuestion {
        id: "shop".into(),
        text: "Where do you repair boards?".into(),
        required: false,
        choices: Vec::new(),
    }];
    c.set_settings(&st).unwrap();
    assert_eq!(c.info().unwrap().join_questions.len(), 1);
    let inv = c
        .create_invite(&CreateInvite {
            uses: Some(1),
            note: "for Ana".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(c.invites().unwrap().len(), 1);
    let mut guest = Client::new(&s.addr, Trust::Pinned(s.fingerprint.clone())).unwrap();
    let r = guest
        .signup(&SignupRequest {
            username: "ana_tech".into(),
            password: "a long enough password".into(),
            invite: Some(inv.token),
            ..Default::default()
        })
        .unwrap();
    assert!(matches!(r, SignupResult::Account(_)));
    assert_eq!(guest.me().unwrap().username, "ana_tech");
    assert_eq!(
        c.invites().unwrap()[0].uses_left,
        0,
        "single-use invite is used up"
    );

    // Submissions: the new reader stages a file and sends it in; the admin
    // looks at the file and publishes it.
    {
        use freebv_api::device::{Device, DeviceFile, FileKind, Licence};
        use freebv_api::submission::{Review, ReviewAction, SubmissionQuery, SubmitRequest};
        let board = dir.path().join("sent.brd");
        std::fs::write(&board, "a board sent for review").unwrap();
        let staged = guest.upload_staged(&board).unwrap();
        let mut d = Device::new("Sent in");
        d.files.push(DeviceFile {
            blob: staged.hash,
            name: "sent.brd".into(),
            size: 0,
            kind: FileKind::Boardview,
            licence: Licence::OwnWork,
            label: String::new(),
        });
        let sub = guest
            .submit(&SubmitRequest {
                target: None,
                device: d,
                records: Vec::new(),
                message: "hello".into(),
            })
            .unwrap();
        let queue = c.submissions(&SubmissionQuery::default()).unwrap();
        assert_eq!(queue.pending, Some(1));
        let got = dir.path().join("reviewed.brd");
        c.download_submitted(&staged.hash, &sub.id, &got, 1 << 20)
            .unwrap();
        assert_eq!(std::fs::read(&got).unwrap(), std::fs::read(&board).unwrap());
        let done = c
            .review_submission(
                &sub.id,
                &Review {
                    action: ReviewAction::Approve,
                    message: String::new(),
                    updated: None,
                },
            )
            .unwrap();
        let dev = done.published.unwrap();
        assert_eq!(guest.device(&dev).unwrap().contributors.len(), 1);
        assert!(guest.device_records(&dev).unwrap().records.is_empty());
        assert_eq!(
            guest.submission(&sub.id).unwrap().state,
            freebv_api::submission::SubmissionState::Approved
        );
    }

    let mut stranger = Client::new(&s.addr, Trust::Pinned(s.fingerprint.clone())).unwrap();
    let SignupResult::Pending { check_token } = stranger
        .signup(&SignupRequest {
            username: "stranger".into(),
            password: "a long enough password".into(),
            note: "I fix laptops".into(),
            ..Default::default()
        })
        .unwrap()
    else {
        panic!("expected a join request")
    };
    assert!(stranger.token().is_none());
    let pending = c.join_requests(None).unwrap();
    assert_eq!(pending.len(), 1);
    c.review_join(&pending[0].id, true, "welcome").unwrap();
    let js = stranger.join_status(&check_token).unwrap();
    assert_eq!(js.state, JoinState::Approved);
    assert_eq!(c.join_requests(Some(JoinState::Approved)).unwrap().len(), 1);
    let inv2 = c.create_invite(&CreateInvite::default()).unwrap();
    c.delete_invite(&inv2.invite.id).unwrap();

    c.logout().unwrap();
    assert!(c.me().is_err());
}

#[test]
fn a_changed_certificate_is_refused() {
    let s = start();
    let wrong = "00:".repeat(31) + "00";
    let c = Client::new(&s.addr, Trust::Pinned(wrong)).unwrap();
    assert!(
        matches!(c.info(), Err(ClientError::CertificateChanged)),
        "{:?}",
        c.info()
    );
}

#[test]
fn http_addresses_are_refused() {
    assert!(Client::new("http://127.0.0.1:8443", Trust::System).is_err());
}

#[test]
fn ai_settings_key_and_status() {
    let s = start();
    let mut c = Client::new(&s.addr, Trust::Pinned(s.fingerprint.clone())).unwrap();
    c.setup(&s.setup_token, "morok", "correct horse battery")
        .unwrap();
    let tf = c.two_factor_begin("correct horse battery").unwrap();
    let secret = freebv_srv::totp::unbase32(&tf.secret).unwrap();
    let code = |shift: u64| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        format!(
            "{:06}",
            freebv_srv::totp::code_at(&secret, now / 30 + shift)
        )
    };
    c.two_factor_enable(&code(0)).unwrap();

    assert!(!c.ai_status().unwrap().enabled);
    let mut a = c.ai_admin().unwrap();
    assert!(a.key.is_none());
    assert!(a.known_models.iter().any(|m| m.id == "claude-haiku-5-5"));
    a.settings.enabled = true;
    a.settings.models = vec!["claude-haiku-5-5".into()];
    c.set_ai_settings(&a.settings).unwrap();
    // On, but no key yet.
    assert!(!c.ai_status().unwrap().enabled);
    let a = c
        .set_ai_key(Some("sk-ant-made-up-test-key-0000"), &code(1))
        .unwrap();
    assert_eq!(a.key.as_deref(), Some("sk-ant-\u{2026}0000"));
    let st = c.ai_status().unwrap();
    assert!(st.enabled && st.needs_age_confirmation && !st.available);
    c.ai_confirm_age().unwrap();
    let st = c.ai_status().unwrap();
    assert!(st.available, "{:?}", st.reason);
    assert_eq!(st.models[0].id, "claude-haiku-5-5");
    assert!(c.ai_ledger(None).unwrap().is_empty());
    assert!(c.info().unwrap().features.iter().any(|f| f == "ai"));

    // A live answer, from a stand-in for the AI service that waits for
    // us before it goes on.
    assert!(st.streaming);
    let go = Arc::new(tokio::sync::Notify::new());
    s.state.ai.set_url(&stand_in(go.clone()));
    let q = freebv_api::ai::TurnRequest {
        model: String::new(),
        messages: vec![serde_json::json!({"role": "user", "content": "hi"})],
        tools: Vec::new(),
    };
    let mut seen = Vec::new();
    let r = c
        .ai_turn_stream(&q, &mut |t| {
            seen.push(t.to_owned());
            go.notify_one();
            true
        })
        .unwrap()
        .unwrap();
    assert_eq!(seen, ["Hello ", "there"], "the first before the second");
    assert_eq!(r.content[0]["text"], "Hello there");
    // Hanging up.
    let r = c.ai_turn_stream(&q, &mut |_| false).unwrap();
    assert!(r.is_none());
    go.notify_one();

    // Community notes: none yet, but the route and its query work.
    let f = freebv_api::search::NOTES_FEATURE;
    assert!(c.info().unwrap().features.iter().any(|x| x == f));
    let n = c
        .search_notes(&freebv_api::search::NoteQuery {
            q: "short on PP3V3".into(),
            board: Some(freebv_api::BlobHash::of(b"board")),
            board_only: true,
            limit: Some(5),
        })
        .unwrap();
    assert!(n.notes.is_empty());
}

/// An AI service that streams "Hello ", waits for `go`, then "there".
fn stand_in(go: Arc<tokio::sync::Notify>) -> String {
    let ev = |v: &str| format!("data: {v}\n\n");
    let first = ev(
        r#"{"type":"message_start","message":{"model":"claude-haiku-5-5","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}"#,
    ) + &ev(
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    ) + &ev(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello "}}"#,
    );
    let rest = ev(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"there"}}"#,
    ) + &ev(r#"{"type":"content_block_stop","index":0}"#)
        + &ev(
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}"#,
        )
        + &ev(r#"{"type":"message_stop"}"#);
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move || {
            let (go, first, rest) = (go.clone(), first.clone(), rest.clone());
            async move {
                use futures::StreamExt;
                let a = futures::stream::once(async move { first });
                let b = futures::stream::once(async move {
                    go.notified().await;
                    rest
                });
                axum::body::Body::from_stream(a.chain(b).map(Ok::<_, std::io::Error>))
            }
        }),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(l.local_addr().unwrap()).unwrap();
                axum::serve(l, app).await.unwrap();
            });
    });
    format!("http://{}/v1/messages", rx.recv().unwrap())
}

/// A server that never stops answering must not fill the memory.
#[test]
fn endless_replies_are_cut_off() {
    use axum::body::{Body, Bytes};
    let dir = tempfile::tempdir().unwrap();
    let tls = freebv_srv::tls::load(&TlsConfig::default(), dir.path()).unwrap();
    let endless = |ok: bool| {
        move || async move {
            let s = futures::stream::repeat_with(|| {
                Ok::<_, std::io::Error>(Bytes::from(vec![b' '; 1 << 20]))
            });
            let status = if ok { 200 } else { 500 };
            axum::http::Response::builder()
                .status(status)
                .body(Body::from_stream(s))
                .unwrap()
        }
    };
    let app = axum::Router::new()
        .route("/api/v1/info", axum::routing::get(endless(true)))
        .route("/api/v1/groups", axum::routing::get(endless(false)));
    let (tx, rx) = std::sync::mpsc::channel();
    let cfg = tls.config.clone();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(l.local_addr().unwrap()).unwrap();
                freebv_srv::serve::serve(l, cfg, app, std::future::pending())
                    .await
                    .unwrap();
            });
    });
    let addr = rx.recv().unwrap().to_string();
    let c = Client::new(&addr, Trust::Pinned(tls.fingerprint.to_lowercase())).unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done.send((c.info().is_err(), c.groups().is_err())).unwrap();
    });
    let r = wait
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("gives up");
    assert_eq!(r, (true, true));
}

/// The server answers "too big" while the file is still being sent.
#[test]
fn a_big_upload_over_the_limit_says_why() {
    let s = start();
    let mut settings = freebv_srv::db::settings(&s.state.db.conn().unwrap()).unwrap();
    settings.private_files_quota = 1 << 20;
    freebv_srv::db::set_settings(&s.state.db.conn().unwrap(), &settings).unwrap();
    let p = probe(&s.addr).unwrap();
    let mut c = Client::new(&s.addr, Trust::Pinned(p.fingerprint)).unwrap();
    c.setup(&s.setup_token, "morok", "correct horse battery")
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("scan.pdf");
    // Not compressible, so all of it would have to be sent.
    let mut x = 1u64;
    let data: Vec<u8> = (0..4 << 20)
        .flat_map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        })
        .collect();
    std::fs::write(&src, data).unwrap();
    for _ in 0..5 {
        let e = c.upload_file(&src, true).unwrap_err();
        assert_eq!(
            e.code(),
            Some(freebv_api::ErrorCode::QuotaExceeded),
            "{e:?}"
        );
    }
    // The connection is still good afterwards.
    c.me().unwrap();
}
