//! Join modes, invites and join requests.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::{PW, T};
use serde_json::{json, Value};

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

async fn signup(t: &T, name: &str, extra: Value) -> common::Reply {
    let mut body = json!({"username": name, "password": PW});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    t.call(Method::POST, "/auth/signup", None, Some(body)).await
}

#[tokio::test]
async fn private_and_invite_only_refuse_signup() {
    let t = T::new();
    let admin = t.setup_admin().await;
    assert_eq!(
        signup(&t, "walkin", json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    set(&t, &admin, json!({"join_mode": "public_invite_only"})).await;
    assert_eq!(
        signup(&t, "walkin", json!({})).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn open_mode_signs_up_with_the_default_role() {
    let t = T::new();
    let admin = t.setup_admin().await;
    set(&t, &admin, json!({"join_mode": "public_open"})).await;
    let r = signup(&t, "newbie", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    assert_eq!(r.json()["result"], "account");
    assert_eq!(r.json()["user"]["role"], "reader");
    assert_eq!(
        signup(&t, "newbie", json!({})).await.status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn admin_invite_makes_an_account_once() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let r = t
        .call(
            Method::POST,
            "/invites",
            Some(&admin),
            Some(json!({"role": "uploader"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    let tok = r.json()["token"].as_str().unwrap().to_owned();
    let r = signup(&t, "tech1", json!({"invite": tok})).await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.json()["user"]["role"], "uploader");
    assert_eq!(
        signup(&t, "tech2", json!({"invite": tok})).await.status,
        StatusCode::FORBIDDEN,
        "used up"
    );
    assert_eq!(
        signup(&t, "tech3", json!({"invite": "made-up"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn user_invites_are_limited_and_reviewed() {
    let t = T::new();
    let admin = t.setup_admin().await;
    // Let readers invite, 2 a month.
    let roles = t.get("/admin/roles", Some(&admin)).await.json();
    let reader = roles
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "reader")
        .unwrap();
    let mut perms: Vec<Value> = reader["permissions"].as_array().unwrap().clone();
    perms.push(json!("users.invite"));
    t.call(
        Method::PUT,
        "/admin/roles/reader",
        Some(&admin),
        Some(json!({"permissions": perms})),
    )
    .await;
    set(&t, &admin, json!({"invites_per_month": 2})).await;
    let (_, bob) = t.user(&admin, "bob", "reader").await;

    // Readers can't pick a role, least of all a bigger one.
    let r = t
        .call(
            Method::POST,
            "/invites",
            Some(&bob),
            Some(json!({"role": "admin"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = t
        .call(Method::POST, "/invites", Some(&bob), Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.json()["invite"]["needs_approval"], true);
    let tok = r.json()["token"].as_str().unwrap().to_owned();
    assert_eq!(
        t.call(Method::POST, "/invites", Some(&bob), Some(json!({})))
            .await
            .status,
        StatusCode::CREATED
    );
    let r = t
        .call(Method::POST, "/invites", Some(&bob), Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "monthly limit");

    // Bob sees only his invites.
    assert_eq!(
        t.get("/invites", Some(&bob))
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // The invited friend waits for review.
    let r = signup(
        &t,
        "friend",
        json!({"invite": tok, "note": "Bob's colleague"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(r.json()["result"], "pending");
    let check = r.json()["check_token"].as_str().unwrap().to_owned();
    let login = t
        .call(
            Method::POST,
            "/auth/login",
            None,
            Some(json!({"username": "friend", "password": PW})),
        )
        .await;
    assert_eq!(
        login.status,
        StatusCode::UNAUTHORIZED,
        "no account before approval"
    );
    // The name is reserved while pending.
    set(&t, &admin, json!({"join_mode": "public_open"})).await;
    assert_eq!(
        signup(&t, "friend", json!({})).await.status,
        StatusCode::CONFLICT
    );

    let list = t.get("/admin/join-requests", Some(&admin)).await.json();
    let req = &list.as_array().unwrap()[0];
    assert_eq!(req["username"], "friend");
    assert!(req["invited_by"].is_string());
    let id = req["id"].as_str().unwrap();
    let r = t
        .call(
            Method::POST,
            &format!("/admin/join-requests/{id}"),
            Some(&admin),
            Some(json!({"approve": true, "message": "welcome"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let st = t
        .call(
            Method::POST,
            "/join-requests/status",
            None,
            Some(json!({"check_token": check})),
        )
        .await;
    assert_eq!(
        st.json(),
        json!({"state": "approved", "message": "welcome"})
    );
    t.login("friend").await;
    let again = t
        .call(
            Method::POST,
            &format!("/admin/join-requests/{id}"),
            Some(&admin),
            Some(json!({"approve": false})),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn approval_mode_checks_answers_and_can_decline() {
    let t = T::new();
    let admin = t.setup_admin().await;
    set(
        &t,
        &admin,
        json!({
            "join_mode": "public_with_approval",
            "join_questions": [
                {"id": "shop", "text": "Where do you repair?", "required": true},
                {"id": "level", "text": "Experience?", "choices": ["beginner", "pro"]}
            ]
        }),
    )
    .await;
    assert_eq!(
        signup(&t, "applicant", json!({})).await.status,
        StatusCode::BAD_REQUEST,
        "required answer"
    );
    let r = signup(
        &t,
        "applicant",
        json!({"answers": {"shop": "Kyiv", "level": "guru"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "not one of the choices");
    let r = signup(
        &t,
        "applicant",
        json!({"answers": {"shop": "Kyiv", "level": "pro", "junk": "dropped"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let check = r.json()["check_token"].as_str().unwrap().to_owned();
    let status = |c: String| {
        t.call(
            Method::POST,
            "/join-requests/status",
            None,
            Some(json!({"check_token": c})),
        )
    };
    assert_eq!(status(check.clone()).await.json()["state"], "pending");

    let list = t.get("/admin/join-requests", Some(&admin)).await.json();
    let req = &list.as_array().unwrap()[0];
    assert_eq!(req["answers"], json!({"shop": "Kyiv", "level": "pro"}));
    let id = req["id"].as_str().unwrap();
    // Readers can't review.
    let (_, reader) = t.user(&admin, "reader1", "reader").await;
    let r = t
        .call(
            Method::POST,
            &format!("/admin/join-requests/{id}"),
            Some(&reader),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .call(
            Method::POST,
            &format!("/admin/join-requests/{id}"),
            Some(&admin),
            Some(json!({"approve": false, "message": "sorry"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        status(check).await.json(),
        json!({"state": "declined", "message": "sorry"})
    );
    let hash: String = t
        .state
        .db
        .conn()
        .unwrap()
        .query_row("SELECT password_hash FROM join_requests", [], |r| r.get(0))
        .unwrap();
    assert!(hash.is_empty(), "the password hash is dropped once decided");
}

#[tokio::test]
async fn invites_can_be_withdrawn_only_by_their_maker_or_admins() {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, m1) = t.user(&admin, "mod1", "moderator").await;
    let (_, m2) = t.user(&admin, "mod2", "moderator").await;
    let r = t
        .call(Method::POST, "/invites", Some(&m1), Some(json!({})))
        .await;
    let id = r.json()["invite"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        r.json()["invite"]["needs_approval"],
        false,
        "reviewers' invites skip review"
    );
    assert_eq!(
        t.call(Method::DELETE, &format!("/invites/{id}"), Some(&m2), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.call(
            Method::DELETE,
            &format!("/invites/{id}"),
            Some(&admin),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
}
