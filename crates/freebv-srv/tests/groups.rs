//! Groups: members, managers, and devices shared with a group.

#![allow(clippy::unwrap_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::T;
use freebv_api::device::{
    Device, DeviceFile, DeviceInfo, DeviceList, FileKind, Licence, SaveDevice, Visibility,
};
use freebv_api::group::{Group, GroupList};
use freebv_api::BlobHash;
use serde_json::json;

struct S {
    t: T,
    ana: String,
    ben: String,
    cat: String,
}

async fn setup() -> S {
    let t = T::new();
    let admin = t.setup_admin().await;
    let (_, ana) = t.user(&admin, "ana", "uploader").await;
    let (_, ben) = t.user(&admin, "ben", "reader").await;
    let (_, cat) = t.user(&admin, "cat", "uploader").await;
    S { t, ana, ben, cat }
}

async fn create_group(t: &T, tok: &str, name: &str) -> Group {
    let r = t
        .call(
            Method::POST,
            "/groups",
            Some(tok),
            Some(json!({"name": name})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    serde_json::from_slice(&r.body).unwrap()
}

async fn add(t: &T, tok: &str, g: &str, who: &str, manager: bool) -> common::Reply {
    t.call(
        Method::PUT,
        &format!("/groups/{g}/members/{who}"),
        Some(tok),
        Some(json!({"manager": manager})),
    )
    .await
}

async fn groups(t: &T, tok: &str) -> Vec<Group> {
    let r = t.get("/groups", Some(tok)).await;
    assert_eq!(r.status, StatusCode::OK);
    serde_json::from_slice::<GroupList>(&r.body).unwrap().groups
}

/// A private device of `tok` with one private file.
async fn private_device(t: &T, tok: &str, name: &str) -> (Device, Vec<u8>) {
    let data = format!("private board {name}").into_bytes();
    assert!(t.put_blob(Some(tok), &data, true).await.status.is_success());
    let mut d = Device::new(name);
    d.files.push(DeviceFile {
        blob: BlobHash::of(&data),
        name: format!("{name}.brd"),
        size: 0,
        kind: FileKind::Boardview,
        licence: Licence::OwnWork,
        label: String::new(),
    });
    let body = serde_json::to_value(SaveDevice {
        device: d.clone(),
        visibility: Visibility::Private,
    })
    .unwrap();
    let r = t
        .call(Method::POST, "/devices", Some(tok), Some(body))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json());
    (d, data)
}

async fn share(t: &T, tok: &str, d: &Device, g: &str, edit: bool) -> StatusCode {
    t.call(
        Method::PUT,
        &format!("/devices/{}/shares/{g}", d.id),
        Some(tok),
        Some(json!({"can_edit": edit})),
    )
    .await
    .status
}

async fn names(t: &T, tok: &str) -> Vec<String> {
    let r = t.get("/devices", Some(tok)).await;
    serde_json::from_slice::<DeviceList>(&r.body)
        .unwrap()
        .devices
        .into_iter()
        .map(|d| d.name)
        .collect()
}

#[tokio::test]
async fn members_and_managers() {
    let s = setup().await;
    let t = &s.t;
    let g = create_group(t, &s.ana, "Shop bench").await;
    assert!(g.you_manage);
    assert_eq!(g.owner, "ana");

    // Not a member: the group doesn't exist for them.
    assert!(groups(t, &s.ben).await.is_empty());
    assert_eq!(
        add(t, &s.ben, &g.id, "ben", false).await.status,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        add(t, &s.ana, &g.id, "ben", false).await.status,
        StatusCode::OK
    );
    assert_eq!(
        add(t, &s.ana, &g.id, "nobody", false).await.status,
        StatusCode::NOT_FOUND
    );
    let bg = &groups(t, &s.ben).await[0];
    assert_eq!(bg.name, "Shop bench");
    assert!(!bg.you_manage);
    assert_eq!(bg.members.len(), 2);

    // Ben doesn't manage: can't add, rename or remove others.
    assert_eq!(
        add(t, &s.ben, &g.id, "cat", false).await.status,
        StatusCode::FORBIDDEN
    );
    let r = t
        .call(
            Method::PATCH,
            &format!("/groups/{}", g.id),
            Some(&s.ben),
            Some(json!({"name": "Mine now"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .call(
            Method::DELETE,
            &format!("/groups/{}/members/ana", g.id),
            Some(&s.ben),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Made a manager, Ben can add Cat, but still can't delete the group
    // or demote the owner.
    assert_eq!(
        add(t, &s.ana, &g.id, "ben", true).await.status,
        StatusCode::OK
    );
    assert_eq!(
        add(t, &s.ben, &g.id, "cat", false).await.status,
        StatusCode::OK
    );
    assert_eq!(
        add(t, &s.ben, &g.id, "ana", false).await.status,
        StatusCode::BAD_REQUEST
    );
    let r = t
        .call(
            Method::DELETE,
            &format!("/groups/{}", g.id),
            Some(&s.ben),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Cat leaves on her own.
    let r = t
        .call(
            Method::DELETE,
            &format!("/groups/{}/members/cat", g.id),
            Some(&s.cat),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(groups(t, &s.cat).await.is_empty());

    // Names are checked.
    let r = t
        .call(
            Method::POST,
            "/groups",
            Some(&s.ana),
            Some(json!({"name": "  "})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // The owner deletes it.
    let r = t
        .call(
            Method::DELETE,
            &format!("/groups/{}", g.id),
            Some(&s.ana),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(groups(t, &s.ben).await.is_empty());
}

#[tokio::test]
async fn shared_devices() {
    let s = setup().await;
    let t = &s.t;
    let g = create_group(t, &s.ana, "Shop").await;
    add(t, &s.ana, &g.id, "ben", false).await;
    let (d, data) = private_device(t, &s.ana, "Bench laptop").await;
    let hash = BlobHash::of(&data);

    // Before sharing, Ben sees nothing.
    assert!(names(t, &s.ben).await.is_empty());
    assert_eq!(
        t.get(&format!("/devices/{}", d.id), Some(&s.ben))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Only the owner shares, and only with a group they are in.
    let other = create_group(t, &s.cat, "Elsewhere").await;
    assert_eq!(
        share(t, &s.ana, &d, &other.id, false).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        share(t, &s.ben, &d, &g.id, false).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        share(t, &s.ana, &d, &g.id, false).await,
        StatusCode::NO_CONTENT
    );

    // Ben now lists, opens and downloads it; Cat still can't.
    assert_eq!(names(t, &s.ben).await, ["Bench laptop"]);
    assert!(names(t, &s.cat).await.is_empty());
    let r = t.get(&format!("/devices/{}", d.id), Some(&s.ben)).await;
    assert_eq!(r.status, StatusCode::OK);
    let info: DeviceInfo = serde_json::from_slice(&r.body).unwrap();
    assert!(!info.can_edit);
    assert!(info.shares.is_empty(), "only the owner sees the shares");
    let owner_view: DeviceInfo = serde_json::from_slice(
        &t.get(&format!("/devices/{}", d.id), Some(&s.ana))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(owner_view.shares.len(), 1);
    assert_eq!(owner_view.shares[0].group_name, "Shop");
    assert_eq!(
        t.get(&format!("/blobs/{hash}"), Some(&s.ben)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.get(&format!("/blobs/{hash}"), Some(&s.cat)).await.status,
        StatusCode::NOT_FOUND
    );

    // Viewing only: no edits.
    let mut changed = d.clone();
    changed.name = "Renamed by Ben".into();
    let body = |dev: &Device, v: Visibility| {
        serde_json::to_value(SaveDevice {
            device: dev.clone(),
            visibility: v,
        })
        .unwrap()
    };
    let put = |tok: String, b: serde_json::Value| {
        let path = format!("/devices/{}", d.id);
        async move { t.call(Method::PUT, &path, Some(&tok), Some(b)).await }
    };
    assert_eq!(
        put(s.ben.clone(), body(&changed, Visibility::Private))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Sharing for editing: an editor may change details but not who sees
    // it, and can't delete it. Editing a private device also needs the
    // editor's own private.files permission, so Cat (an uploader) edits.
    add(t, &s.ana, &g.id, "cat", false).await;
    assert_eq!(
        share(t, &s.ana, &d, &g.id, true).await,
        StatusCode::NO_CONTENT
    );
    let mut by_cat = d.clone();
    by_cat.name = "Renamed by Cat".into();
    let r = put(s.cat.clone(), body(&by_cat, Visibility::Private)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let r = put(s.cat.clone(), body(&by_cat, Visibility::Public)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .call(
            Method::DELETE,
            &format!("/devices/{}", d.id),
            Some(&s.cat),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Leaving the group, or the share ending, takes access away.
    t.call(
        Method::DELETE,
        &format!("/groups/{}/members/cat", g.id),
        Some(&s.cat),
        None,
    )
    .await;
    assert!(names(t, &s.cat).await.is_empty());
    let r = t
        .call(
            Method::DELETE,
            &format!("/devices/{}/shares/{}", d.id, g.id),
            Some(&s.ana),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(names(t, &s.ben).await.is_empty());
    assert_eq!(
        t.get(&format!("/blobs/{hash}"), Some(&s.ben)).await.status,
        StatusCode::NOT_FOUND
    );

    // Deleting the group ends its shares.
    share(t, &s.ana, &d, &g.id, false).await;
    assert_eq!(names(t, &s.ben).await.len(), 1);
    t.call(
        Method::DELETE,
        &format!("/groups/{}", g.id),
        Some(&s.ana),
        None,
    )
    .await;
    assert!(names(t, &s.ben).await.is_empty());
}
