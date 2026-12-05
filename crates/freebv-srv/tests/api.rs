//! HTTP API: setup, sessions, blobs, admin actions and their safety rules.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::{PW, T};
use serde_json::json;

#[tokio::test]
async fn info_is_public_and_tracks_setup() {
    let t = T::new();
    let r = t.get("/info", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["needs_setup"], true);
    assert_eq!(r.json()["join_mode"], "private");
    t.setup_admin().await;
    assert_eq!(t.get("/info", None).await.json()["needs_setup"], false);
}

#[tokio::test]
async fn setup_needs_the_token_and_works_once() {
    let t = T::new();
    let tok = freebv_srv::setup::ensure_token(&t.state.db.conn().unwrap())
        .unwrap()
        .unwrap();
    let body = |token: &str| json!({"setup_token": token, "username": "boss", "password": PW});
    let r = t
        .call(Method::POST, "/setup", None, Some(body("wrong")))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t.call(Method::POST, "/setup", None, Some(body(&tok))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["user"]["role"], "admin");
    let again = json!({"setup_token": tok, "username": "evil", "password": PW});
    let r = t.call(Method::POST, "/setup", None, Some(again)).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "a used token never works again"
    );
}

#[tokio::test]
async fn login_errors_do_not_say_which_part_was_wrong() {
    let t = T::new();
    let admin = t.setup_admin().await;
    t.user(&admin, "bob", "reader").await;
    let try_login = |u: &'static str, p: &'static str| {
        t.call(
            Method::POST,
            "/auth/login",
            None,
            Some(json!({"username": u, "password": p})),
        )
    };
    let a = try_login("bob", "wrong password!").await;
    let b = try_login("nobody", "wrong password!").await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.body, b.body);
}

#[tokio::test]
async fn login_is_rate_limited_per_username() {
    let t = T::new();
    let admin = t.setup_admin().await;
    t.user(&admin, "bob", "reader").await;
    let mut limited = false;
    for _ in 0..10 {
        let r = t
            .call(
                Method::POST,
                "/auth/login",
                None,
                Some(json!({"username": "bob", "password": "nope nope nope"})),
            )
            .await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

#[tokio::test]
async fn bad_tokens_are_rejected() {
    let t = T::new();
    t.setup_admin().await;
    for tok in ["", "x", &"a".repeat(500), "Bearer"] {
        assert_eq!(
            t.get("/me", Some(tok)).await.status,
            StatusCode::UNAUTHORIZED,
            "{tok}"
        );
    }
    let r = t
        .send(
            axum::http::Request::get("/api/v1/me")
                .header("authorization", "Basic YWRtaW46eA==")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sessions_end_on_logout_suspend_and_password_change() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (id, bob) = t.user(&admin, "bob", "reader").await;
    assert_eq!(t.get("/me", Some(&bob)).await.status, StatusCode::OK);
    assert_eq!(
        t.call(Method::POST, "/auth/logout", Some(&bob), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        t.get("/me", Some(&bob)).await.status,
        StatusCode::UNAUTHORIZED
    );

    let bob = t.login("bob").await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{id}"),
            Some(&admin),
            Some(json!({"suspended": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.get("/me", Some(&bob)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = t
        .call(
            Method::POST,
            "/auth/login",
            None,
            Some(json!({"username": "bob", "password": PW})),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "suspended users can't sign in"
    );

    t.call(
        Method::PATCH,
        &format!("/admin/users/{id}"),
        Some(&admin),
        Some(json!({"suspended": false})),
    )
    .await;
    let bob = t.login("bob").await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{id}"),
            Some(&admin),
            Some(json!({"password": "a brand new password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.get("/me", Some(&bob)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn upload_download_and_dedup_access() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, up) = t.user(&admin, "uploader1", "uploader").await;
    let (_, up2) = t.user(&admin, "uploader2", "uploader").await;
    let (_, reader) = t.user(&admin, "reader1", "reader").await;
    let data = b"BRD board file contents".repeat(100);
    let hash = blake3::hash(&data).to_hex().to_string();

    let r = t.put_blob(Some(&up), &data, false).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let r = t.get(&format!("/blobs/{hash}"), Some(&up)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, data);
    assert_eq!(r.headers["x-freebv-blake3"], hash.as_str());
    assert_eq!(r.headers["x-freebv-encoding"], "identity");

    // Others who only know the hash get nothing.
    for tok in [Some(up2.as_str()), Some(reader.as_str()), None] {
        assert_eq!(
            t.get(&format!("/blobs/{hash}"), tok).await.status,
            StatusCode::NOT_FOUND
        );
    }
    // "missing" still asks them for the bytes.
    let r = t
        .call(
            Method::POST,
            "/blobs/missing",
            Some(&up2),
            Some(json!({"hashes": [hash]})),
        )
        .await;
    assert_eq!(r.json()["missing"][0], hash.as_str());
    let r = t
        .call(
            Method::POST,
            "/blobs/missing",
            Some(&up),
            Some(json!({"hashes": [hash]})),
        )
        .await;
    assert_eq!(r.json()["missing"].as_array().unwrap().len(), 0);
    // Sending the real bytes grants access without storing a second copy.
    let r = t.put_blob(Some(&up2), &data, false).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.get(&format!("/blobs/{hash}"), Some(&up2)).await.status,
        StatusCode::OK
    );
    let n: i64 = t
        .state
        .db
        .conn()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn hostile_uploads() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let data = vec![42u8; 1000];
    let hash = blake3::hash(&data).to_hex().to_string();
    // Wrong hash.
    let other = blake3::hash(b"other").to_hex().to_string();
    let r = t
        .put_blob_as(Some(&admin), &other, data.clone(), false, &[])
        .await;
    assert_eq!(
        (r.status, r.json()["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("hash_mismatch"))
    );
    // Not a hash at all, including path tricks.
    for bad in ["..%2F..%2Fetc%2Fpasswd", "ABCDEF", &hash.to_uppercase()] {
        let r = t
            .put_blob_as(Some(&admin), bad, data.clone(), false, &[])
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Unknown encoding.
    let r = t
        .put_blob_as(
            Some(&admin),
            &hash,
            data.clone(),
            false,
            &[("x-freebv-encoding", "gzip")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Over the size limit: refused from the declared size, and from the
    // bytes when the size is not declared.
    let r = t
        .call(Method::GET, "/admin/settings", Some(&admin), None)
        .await
        .json();
    let mut s = r.clone();
    s["max_file_size"] = json!(500);
    assert_eq!(
        t.call(Method::PUT, "/admin/settings", Some(&admin), Some(s))
            .await
            .status,
        StatusCode::OK
    );
    let r = t
        .put_blob_as(
            Some(&admin),
            &hash,
            data.clone(),
            false,
            &[("x-freebv-size", "1000")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let r = t
        .put_blob_as(Some(&admin), &hash, data.clone(), false, &[])
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A zstd bomb stops at the limit too.
    let bomb = zstd::encode_all(&vec![0u8; 50 << 20][..], 19).unwrap();
    let zeros = blake3::hash(&vec![0u8; 50 << 20]).to_hex().to_string();
    let r = t
        .put_blob_as(
            Some(&admin),
            &zeros,
            bomb,
            false,
            &[("x-freebv-encoding", "zstd")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn private_quota_and_switch() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (id, up) = t.user(&admin, "uploader1", "uploader").await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{id}"),
            Some(&admin),
            Some(json!({"private_files_quota": 1500})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        t.put_blob(Some(&up), &[1u8; 1000], true).await.status,
        StatusCode::CREATED
    );
    let r = t.put_blob(Some(&up), &[2u8; 1000], true).await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        t.put_blob(Some(&up), &[2u8; 1000], false).await.status,
        StatusCode::CREATED,
        "public files don't count"
    );
    assert_eq!(
        t.get("/me", Some(&up)).await.json()["private_files_used"],
        1000
    );

    let mut s = t.get("/admin/settings", Some(&admin)).await.json();
    s["private_files_enabled"] = json!(false);
    t.call(Method::PUT, "/admin/settings", Some(&admin), Some(s))
        .await;
    assert_eq!(
        t.put_blob(Some(&up), &[3u8; 10], true).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn server_always_keeps_an_admin() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let me = t.get("/me", Some(&admin)).await.json();
    let id = me["id"].as_str().unwrap();
    for change in [json!({"role": "reader"}), json!({"suspended": true})] {
        let r = t
            .call(
                Method::PATCH,
                &format!("/admin/users/{id}"),
                Some(&admin),
                Some(change),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
    }
    let r = t
        .call(
            Method::PUT,
            "/admin/roles/admin",
            Some(&admin),
            Some(json!({"permissions": []})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.get("/me", Some(&admin)).await.json()["role"], "admin");
}

#[tokio::test]
async fn moderators_manage_readers_but_not_admins() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let admin_id = t.get("/me", Some(&admin)).await.json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, m) = t.user(&admin, "mod1", "moderator").await;
    let (rid, _) = t.user(&admin, "reader1", "reader").await;
    let cases = [
        (&rid, json!({"suspended": true}), StatusCode::OK),
        (&rid, json!({"trusted": true}), StatusCode::OK),
        (&rid, json!({"role": "admin"}), StatusCode::FORBIDDEN),
        (
            &rid,
            json!({"private_files_quota": 1}),
            StatusCode::FORBIDDEN,
        ),
        (&admin_id, json!({"suspended": true}), StatusCode::FORBIDDEN),
    ];
    for (id, body, want) in cases {
        let r = t
            .call(
                Method::PATCH,
                &format!("/admin/users/{id}"),
                Some(&m),
                Some(body),
            )
            .await;
        assert_eq!(r.status, want);
    }
}

#[tokio::test]
async fn custom_roles_work_and_are_protected() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let r = t
        .call(
            Method::PUT,
            "/admin/roles/archivist",
            Some(&admin),
            Some(json!({"permissions": ["content.read", "private.files"]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let (_, a) = t.user(&admin, "arch", "archivist").await;
    assert_eq!(
        t.put_blob(Some(&a), b"mine", true).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        t.put_blob(Some(&a), b"public", false).await.status,
        StatusCode::FORBIDDEN
    );
    let del = t
        .call(Method::DELETE, "/admin/roles/archivist", Some(&admin), None)
        .await;
    assert_eq!(del.status, StatusCode::CONFLICT, "in use");
    let del = t
        .call(Method::DELETE, "/admin/roles/reader", Some(&admin), None)
        .await;
    assert_eq!(del.status, StatusCode::BAD_REQUEST, "built-in");
    for bad in [
        json!({"permissions": ["../x"]}),
        json!({"permissions": ["ADMIN.ALL"]}),
    ] {
        let r = t
            .call(Method::PUT, "/admin/roles/x2", Some(&admin), Some(bad))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    let r = t
        .call(
            Method::PUT,
            "/admin/roles/Bad%20Name",
            Some(&admin),
            Some(json!({"permissions": []})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn settings_are_validated() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let s = t.get("/admin/settings", Some(&admin)).await.json();
    for (k, v) in [
        (
            "community_links",
            json!([{"label": "x", "url": "javascript:alert(1)"}]),
        ),
        ("name", json!("")),
        ("default_role", json!("ghost")),
        ("max_file_size", json!(0)),
    ] {
        let mut bad = s.clone();
        bad[k] = v;
        let r = t
            .call(Method::PUT, "/admin/settings", Some(&admin), Some(bad))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{k}");
    }
    assert_eq!(
        t.get("/admin/settings", Some(&admin)).await.json(),
        s,
        "nothing bad was saved"
    );
}

#[tokio::test]
async fn audit_log_records_admin_actions() {
    let t = T::new();
    let admin = t.setup_admin().await;
    t.user(&admin, "bob", "reader").await;
    let log = t.get("/admin/audit", Some(&admin)).await.json();
    let actions: Vec<_> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    for a in ["setup.first_admin", "user.create", "auth.login"] {
        assert!(actions.iter().any(|x| x == a), "{actions:?}");
    }
}

#[tokio::test]
async fn oversized_json_and_unknown_routes() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let big = json!({"hashes": vec!["a"; 300_000]});
    let r = t
        .call(Method::POST, "/blobs/missing", Some(&admin), Some(big))
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let r = t.get("/nope", None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["code"], "not_found");
}
