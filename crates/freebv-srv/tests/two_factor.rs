//! Two-factor sign-in and the admin check.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::{code, PW, T};
use serde_json::json;

#[tokio::test]
async fn admins_need_two_factor_by_default() {
    let t = T::new();
    let tok = freebv_srv::setup::ensure_token(&t.state.db.conn().unwrap())
        .unwrap()
        .unwrap();
    let r = t
        .call(
            Method::POST,
            "/setup",
            None,
            Some(json!({"setup_token": tok, "username": "admin", "password": PW})),
        )
        .await;
    let admin = r.json()["token"].as_str().unwrap().to_owned();
    let r = t.get("/admin/settings", Some(&admin)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["code"], "two_factor_required");
    // Turning it on unlocks admin work in this session.
    t.enable_2fa(&admin).await;
    assert_eq!(
        t.get("/admin/settings", Some(&admin)).await.status,
        StatusCode::OK
    );
    assert_eq!(t.get("/me", Some(&admin)).await.json()["two_factor"], true);
}

#[tokio::test]
async fn login_needs_the_code_and_codes_cannot_be_replayed() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, bob) = t.user(&admin, "bob", "reader").await;
    let secret = t.enable_2fa(&bob).await;
    let login = |totp: Option<String>| {
        t.call(
            Method::POST,
            "/auth/login",
            None,
            Some(json!({"username": "bob", "password": PW, "totp": totp})),
        )
    };
    let r = login(None).await;
    assert_eq!(
        (r.status, r.json()["code"].clone()),
        (StatusCode::FORBIDDEN, json!("two_factor_required"))
    );
    assert_eq!(
        login(Some("000000".into())).await.status,
        StatusCode::FORBIDDEN
    );
    // The enable step used the current code; the next one works once.
    let next = code(&secret, 1);
    assert_eq!(login(Some(next.clone())).await.status, StatusCode::OK);
    assert_eq!(
        login(Some(next)).await.status,
        StatusCode::FORBIDDEN,
        "replay refused"
    );
}

#[tokio::test]
async fn enabling_signs_out_other_sessions_and_begin_needs_the_password() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, bob1) = t.user(&admin, "bob", "reader").await;
    let bob2 = t.login("bob").await;
    let r = t
        .call(
            Method::POST,
            "/me/two-factor/begin",
            Some(&bob1),
            Some(json!({"password": "not the password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    t.enable_2fa(&bob1).await;
    assert_eq!(t.get("/me", Some(&bob1)).await.status, StatusCode::OK);
    assert_eq!(
        t.get("/me", Some(&bob2)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn stale_admin_check_must_be_renewed() {
    let t = T::new();
    let admin = t.setup_admin().await;
    // Age this session's check past 12 hours.
    t.state
        .db
        .conn()
        .unwrap()
        .execute("UPDATE sessions SET mfa_at = mfa_at - 13 * 3600", [])
        .unwrap();
    let r = t.get("/admin/audit", Some(&admin)).await;
    assert_eq!(r.json()["code"], "two_factor_required");
    let secret: Vec<u8> = t
        .state
        .db
        .conn()
        .unwrap()
        .query_row(
            "SELECT totp_secret FROM users WHERE username = 'admin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let r = t
        .call(
            Method::POST,
            "/auth/two-factor",
            Some(&admin),
            Some(json!({"code": code(&secret, 1)})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.json());
    assert_eq!(
        t.get("/admin/audit", Some(&admin)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn admins_can_reset_a_lost_authenticator() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (id, bob) = t.user(&admin, "bob", "reader").await;
    t.enable_2fa(&bob).await;
    let r = t
        .call(
            Method::PATCH,
            &format!("/admin/users/{id}"),
            Some(&admin),
            Some(json!({"reset_two_factor": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["two_factor"], false);
    assert_eq!(
        t.get("/me", Some(&bob)).await.status,
        StatusCode::UNAUTHORIZED,
        "signed out"
    );
    t.login("bob").await;
}

#[tokio::test]
async fn the_setting_can_be_turned_off() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let mut s = t.get("/admin/settings", Some(&admin)).await.json();
    s["admin_two_factor"] = json!(false);
    t.call(Method::PUT, "/admin/settings", Some(&admin), Some(s))
        .await;
    let (_, admin2) = t.user(&admin, "second", "admin").await;
    assert_eq!(
        t.get("/admin/settings", Some(&admin2)).await.status,
        StatusCode::OK
    );
}
