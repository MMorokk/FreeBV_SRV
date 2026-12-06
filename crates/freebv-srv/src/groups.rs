//! Groups and their members. See `freebv_api::group`; device shares are
//! in `devices.rs`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use freebv_api::group::{
    clean_name, Group, GroupList, Member, MemberUpdate, SaveGroup, MAX_MEMBERS, MAX_OWNED,
};
use freebv_api::perm::builtin;
use freebv_api::ErrorCode;

use crate::app::{AppState, User};
use crate::db::{self, GroupRow};
use crate::error::{AppError, AppResult};

fn group_view(c: &rusqlite::Connection, g: GroupRow, me: &str) -> Result<Group, db::DbError> {
    let members = db::members(c, &g.id)?;
    let you_manage = members.iter().any(|(id, _, m)| id == me && *m);
    Ok(Group {
        id: g.id,
        name: g.name,
        owner: g.owner_name,
        members: members
            .into_iter()
            .map(|(_, username, manager)| Member { username, manager })
            .collect(),
        you_manage,
    })
}

/// Loads a group the caller is in, with whether they manage it. Groups the
/// caller is not in look the same as groups that don't exist.
async fn mine(st: &AppState, u: &User, id: String) -> AppResult<(GroupRow, bool)> {
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let Some(g) = db::group(c, &id)? else {
                return Ok(None);
            };
            Ok(db::membership(c, &id, &uid)?.map(|m| (g, m)))
        })
        .await?
        .ok_or_else(AppError::not_found)
}

pub async fn list(State(st): State<AppState>, u: User) -> AppResult<Json<GroupList>> {
    u.require(builtin::READ)?;
    let uid = u.id().to_owned();
    let groups = st
        .db
        .run(move |c| {
            db::groups_of(c, &uid)?
                .into_iter()
                .map(|g| group_view(c, g, &uid))
                .collect()
        })
        .await?;
    Ok(Json(GroupList { groups }))
}

pub async fn create(
    State(st): State<AppState>,
    u: User,
    Json(req): Json<SaveGroup>,
) -> AppResult<(StatusCode, Json<Group>)> {
    u.require(builtin::READ)?;
    let name = clean_name(&req.name).map_err(AppError::bad)?;
    let uid = u.id().to_owned();
    let id = freebv_api::freebv_proto::Id::new().to_string();
    let g = st
        .db
        .run(move |c| {
            if db::groups_owned(c, &uid)? >= MAX_OWNED {
                return Ok(None);
            }
            db::insert_group(c, &id, &name, &uid)?;
            db::audit(c, Some(&uid), "group.create", &id, &name)?;
            let g = db::group(c, &id)?.ok_or_else(|| db::DbError::Corrupt("group".into()))?;
            group_view(c, g, &uid).map(Some)
        })
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::QuotaExceeded,
                format!("you can own at most {MAX_OWNED} groups"),
            )
        })?;
    Ok((StatusCode::CREATED, Json(g)))
}

pub async fn rename(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
    Json(req): Json<SaveGroup>,
) -> AppResult<Json<Group>> {
    let (g, manager) = mine(&st, &u, id).await?;
    if !manager {
        return Err(AppError::forbidden());
    }
    let name = clean_name(&req.name).map_err(AppError::bad)?;
    let uid = u.id().to_owned();
    let g = st
        .db
        .run(move |c| {
            db::rename_group(c, &g.id, &name)?;
            db::audit(c, Some(&uid), "group.rename", &g.id, &name)?;
            let g = db::group(c, &g.id)?.ok_or_else(|| db::DbError::Corrupt("group".into()))?;
            group_view(c, g, &uid)
        })
        .await?;
    Ok(Json(g))
}

pub async fn delete(
    State(st): State<AppState>,
    u: User,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let (g, _) = mine(&st, &u, id).await?;
    if g.owner_id != u.id() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "only the group's owner can delete it",
        ));
    }
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let tx = c.transaction()?;
            // Devices shared with the group must leave members' searches.
            for d in db::delete_group(&tx, &g.id)? {
                db::queue_device_id(&tx, &d)?;
            }
            db::audit(&tx, Some(&uid), "group.delete", &g.id, &g.name)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    st.index_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

pub async fn set_member(
    State(st): State<AppState>,
    u: User,
    Path((id, username)): Path<(String, String)>,
    Json(req): Json<MemberUpdate>,
) -> AppResult<Json<Group>> {
    let (g, manager) = mine(&st, &u, id).await?;
    if !manager {
        return Err(AppError::forbidden());
    }
    let uid = u.id().to_owned();
    let res = st
        .db
        .run(move |c| {
            let Some(user) = db::user_by_name(c, &username)? else {
                return Ok(Err(AppError::not_found()));
            };
            if user.id == g.owner_id && !req.manager {
                return Ok(Err(AppError::bad("the owner always manages the group")));
            }
            let new = db::membership(c, &g.id, &user.id)?.is_none();
            if new && db::member_count(c, &g.id)? >= MAX_MEMBERS {
                return Ok(Err(AppError::new(
                    ErrorCode::QuotaExceeded,
                    format!("a group has at most {MAX_MEMBERS} members"),
                )));
            }
            db::set_member(c, &g.id, &user.id, req.manager)?;
            let what = if req.manager { "manager" } else { "member" };
            db::audit(
                c,
                Some(&uid),
                "group.member",
                &g.id,
                &format!("{username} {what}"),
            )?;
            let g = db::group(c, &g.id)?.ok_or_else(|| db::DbError::Corrupt("group".into()))?;
            group_view(c, g, &uid).map(Ok)
        })
        .await??;
    Ok(Json(res))
}

pub async fn remove_member(
    State(st): State<AppState>,
    u: User,
    Path((id, username)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    let (g, manager) = mine(&st, &u, id).await?;
    let uid = u.id().to_owned();
    st.db
        .run(move |c| {
            let Some(user) = db::user_by_name(c, &username)? else {
                return Ok(Err(AppError::not_found()));
            };
            let leaving = user.id == uid;
            if !manager && !leaving {
                return Ok(Err(AppError::forbidden()));
            }
            if user.id == g.owner_id {
                return Ok(Err(AppError::bad(
                    "the owner can't leave; delete the group instead",
                )));
            }
            if db::membership(c, &g.id, &user.id)?.is_none() {
                return Ok(Err(AppError::not_found()));
            }
            db::remove_member(c, &g.id, &user.id)?;
            db::audit(c, Some(&uid), "group.remove", &g.id, &username)?;
            Ok(Ok(()))
        })
        .await??;
    Ok(StatusCode::NO_CONTENT)
}
