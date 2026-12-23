//! Database schema, defaults, blob references and quotas.

#![allow(clippy::unwrap_used)] // test helpers

use freebv_api::perm::{builtin, Permission, Role};
use freebv_api::settings::{Settings, GIB};
use freebv_srv::db::{self, Db};
use freebv_srv::storage::hash_bytes;

fn add_user(c: &rusqlite::Connection, id: &str, role: &str) {
    c.execute(
        "INSERT INTO users (id, username, password_hash, role, created) VALUES (?1, ?1, 'x', ?2, 0)",
        [id, role],
    )
    .unwrap();
}

#[test]
fn new_database_has_defaults() {
    let db = Db::memory().unwrap();
    let c = db.conn().unwrap();
    assert_eq!(db::settings(&c).unwrap(), Settings::default());
    let roles = db::roles(&c).unwrap();
    let names: Vec<_> = roles.iter().map(|r| r.name.as_str()).collect();
    for n in ["admin", "moderator", "uploader", "reader"] {
        assert!(names.contains(&n), "{names:?}");
    }
    assert!(roles.iter().all(|r| r.builtin));
}

#[test]
fn reopening_keeps_data_and_does_not_reseed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("srv.db");
    {
        let db = Db::open(&path).unwrap();
        let c = db.conn().unwrap();
        let mut s = db::settings(&c).unwrap();
        s.name = "Shop".into();
        db::set_settings(&c, &s).unwrap();
        let mut reader = db::role(&c, "reader").unwrap().unwrap();
        reader.permissions.retain(|p| p.as_str() != builtin::SUBMIT);
        db::put_role(&c, &reader).unwrap();
    }
    let db = Db::open(&path).unwrap();
    let c = db.conn().unwrap();
    assert_eq!(db::settings(&c).unwrap().name, "Shop");
    assert!(
        !db::role(&c, "reader")
            .unwrap()
            .unwrap()
            .allows(builtin::SUBMIT),
        "admin edits survive restarts"
    );
}

#[test]
fn newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("srv.db");
    drop(Db::open(&path).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 999)
        .unwrap();
    assert!(Db::open(&path).is_err());
}

#[test]
fn custom_roles() {
    let db = Db::memory().unwrap();
    let c = db.conn().unwrap();
    let r = Role {
        name: "trusted_uploader".into(),
        permissions: [builtin::READ, builtin::UPLOAD, "plugin.example.run"]
            .into_iter()
            .map(|p| Permission::new(p).unwrap())
            .collect(),
        builtin: false,
    };
    db::put_role(&c, &r).unwrap();
    let back = db::role(&c, "trusted_uploader").unwrap().unwrap();
    assert_eq!(back, r);
}

#[test]
fn blob_refs_and_quota() {
    let db = Db::memory().unwrap();
    let c = db.conn().unwrap();
    add_user(&c, "alice", "uploader");
    add_user(&c, "bob", "reader");
    let a = hash_bytes(b"a");
    let b = hash_bytes(b"b");
    assert!(db::insert_blob(&c, &a, 3 * GIB).unwrap());
    assert!(
        !db::insert_blob(&c, &a, 3 * GIB).unwrap(),
        "dedup: one row per hash"
    );
    db::insert_blob(&c, &b, 100).unwrap();
    db::add_blob_ref(&c, &a, "alice", true).unwrap();
    db::add_blob_ref(&c, &b, "alice", false).unwrap();
    assert_eq!(
        db::private_files_used(&c, "alice").unwrap(),
        3 * GIB,
        "public files don't count"
    );
    assert!(db::can_read_blob(&c, &a, "alice").unwrap());
    assert!(
        !db::can_read_blob(&c, &a, "bob").unwrap(),
        "knowing a hash is not access"
    );
    db::add_blob_ref(&c, &a, "alice", false).unwrap();
    assert_eq!(db::private_files_used(&c, "alice").unwrap(), 0);
}

#[test]
fn unknown_role_is_rejected_by_foreign_key() {
    let db = Db::memory().unwrap();
    let c = db.conn().unwrap();
    let r = c.execute(
        "INSERT INTO users (id, username, password_hash, role, created) VALUES ('x', 'x', 'x', 'nope', 0)",
        [],
    );
    assert!(r.is_err());
}

#[test]
fn audit_log() {
    let db = Db::memory().unwrap();
    let c = db.conn().unwrap();
    db::audit(&c, None, "server.start", "", "").unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
}

/// People saving at the same moment wait for each other; nobody gets
/// "database is locked".
#[test]
fn writers_at_the_same_time_wait_for_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("srv.db")).unwrap();
    let start = std::sync::Barrier::new(6);
    std::thread::scope(|s| {
        for w in 0..6 {
            let (db, start) = (&db, &start);
            s.spawn(move || {
                start.wait();
                for i in 0..40 {
                    // Look first, then write, like most requests.
                    let mut c = db.conn().unwrap();
                    let tx = c.transaction().unwrap();
                    db::settings(&tx).unwrap();
                    db::audit(&tx, None, "test", "", &format!("{w} {i}")).unwrap();
                    tx.commit().unwrap();
                }
            });
        }
    });
    let n: i64 = (db.conn().unwrap())
        .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 240);
}
