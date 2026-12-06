//! Groups: people on one server who share devices, such as a repair shop's
//! technicians.
//!
//! - `GET /api/v1/groups`: the groups the caller is in.
//! - `POST /api/v1/groups` with [`SaveGroup`]: a new group; the caller
//!   becomes its owner and a manager.
//! - `PATCH /api/v1/groups/{id}` with [`SaveGroup`]: rename (managers).
//! - `DELETE /api/v1/groups/{id}`: the owner deletes it; its shares go.
//! - `PUT /api/v1/groups/{id}/members/{username}` with [`MemberUpdate`]:
//!   managers add someone or change whether they manage.
//! - `DELETE /api/v1/groups/{id}/members/{username}`: managers remove
//!   someone; anyone can leave. The owner can't be removed.
//! - `PUT /api/v1/devices/{id}/shares/{group}` with [`ShareUpdate`]: the
//!   device's owner shares it with a group they are in, to view or to
//!   edit. `DELETE` stops sharing.
//!
//! Members of a group can list, search, open and download the devices
//! shared with it, even private ones. With `can_edit` they can also change
//! a device's name, details and files, but never its visibility, sharing,
//! or delete it. Groups are not visible to people outside them.

use serde::{Deserialize, Serialize};

/// Most groups one person can own.
pub const MAX_OWNED: usize = 50;
/// Most members in a group.
pub const MAX_MEMBERS: usize = 500;
/// Longest group name, in characters.
pub const MAX_NAME: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// The owner's username.
    pub owner: String,
    pub members: Vec<Member>,
    /// Whether the caller may rename it and change its members.
    pub you_manage: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub username: String,
    pub manager: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupList {
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveGroup {
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberUpdate {
    #[serde(default)]
    pub manager: bool,
}

/// A group a device is shared with, as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceShare {
    pub group: String,
    pub group_name: String,
    pub can_edit: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareUpdate {
    #[serde(default)]
    pub can_edit: bool,
}

/// Trims a group name; `Err` says what is wrong.
pub fn clean_name(name: &str) -> Result<String, String> {
    let n: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    if n.is_empty() {
        return Err("a group needs a name".into());
    }
    if n.chars().count() > MAX_NAME {
        return Err(format!("group names are at most {MAX_NAME} characters"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(clean_name("  Bench 2\n").unwrap(), "Bench 2");
        assert!(clean_name("   ").is_err());
        assert!(clean_name(&"x".repeat(81)).is_err());
    }
}
