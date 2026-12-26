//! Tests of the server's database and group logic. They need PostgreSQL
//! running with the `DB_*` settings of `.env` (see DATABASE.md).

use semaphore::group::Group as SemaphoreGroup;
use semaphore::identity::Identity;
use server::config::Config;
use server::database::{Database, DbError, NewFile};
use server::error::AppError;
use server::group;

/// Commitment (decimal string) of a deterministic test identity.
fn commitment(seed: &str) -> String {
    Identity::new(seed.as_bytes()).commitment().to_string()
}

/// Unique seed so DB tests can run in parallel without clashing.
fn unique(prefix: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

async fn db() -> Database {
    let config = Config::from_env().expect("Failed to load the configuration");
    let db = Database::new(&config.db)
        .await
        .expect("Unable to connect to database");
    db.create_db()
        .await
        .expect("Failed to create database tables");
    db
}

fn new_file<'a>(name: &'a str, size: i64, version: i32, token_hash: &'a str) -> NewFile<'a> {
    NewFile {
        name,
        size,
        key_epoch: 0,
        version,
        write_token_hash: token_hash,
        write_token: None,
    }
}

/// A `store` step that always works.
async fn ok() -> std::io::Result<()> {
    Ok(())
}

// ---------- no database needed ----------

#[test]
fn env_test() {
    let config = Config::from_env().expect("Failed to load the configuration");
    assert!(!config.db.host.is_empty());
    assert!(!config.db.user.is_empty());
}

#[test]
fn commitment_roundtrip() {
    let c = commitment("alice");
    let element = group::commitment_to_element(&c).unwrap();
    assert_eq!(group::element_to_string(&element), c);
}

#[test]
fn invalid_commitment_is_rejected() {
    assert!(matches!(
        group::commitment_to_element("not-a-number"),
        Err(AppError::InvalidCommitment(_))
    ));
}

// ---------- database ----------

#[tokio::test]
async fn create_database() {
    let config = Config::from_env().expect("Failed to load the configuration");
    let db = Database::new(&config.db)
        .await
        .expect("Unable to connect to database");
    assert!(db.create_db().await.is_ok());
    // Idempotent
    assert!(db.create_db().await.is_ok());
}

#[tokio::test]
async fn create_group_adds_owner_as_member() {
    let db = db().await;
    let owner = commitment(&unique("owner"));

    let id = group::create_group(&db, "Test Group", &owner, None)
        .await
        .unwrap();

    let row = db.get_group(id).await.unwrap().unwrap();
    assert_eq!(row.name, "Test Group");
    assert_eq!(row.owner_commitment, owner);
    assert!(row.merkle_root.is_some());
    assert_eq!(db.get_members(id).await.unwrap(), vec![owner.clone()]);

    let mine = db.get_my_groups(&owner).await.unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, id);
}

#[tokio::test]
async fn add_member_updates_root_and_matches_semaphore() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let bob = commitment(&unique("bob"));

    let id = group::create_group(&db, "G", &owner, None).await.unwrap();
    let root_before = db
        .get_group(id)
        .await
        .unwrap()
        .unwrap()
        .merkle_root
        .unwrap();

    let root_after = group::add_member(&db, id, &owner, &bob, &[]).await.unwrap();
    assert_ne!(root_before, root_after);
    assert_eq!(
        db.get_group(id)
            .await
            .unwrap()
            .unwrap()
            .merkle_root
            .unwrap(),
        root_after
    );
    assert_eq!(
        db.get_members(id).await.unwrap(),
        vec![owner.clone(), bob.clone()]
    );

    // Root stored in the DB equals the root Semaphore computes for the same leaves,
    // so a client rebuilding the tree will produce proofs against this root.
    let expected = SemaphoreGroup::new(&[
        group::commitment_to_element(&owner).unwrap(),
        group::commitment_to_element(&bob).unwrap(),
    ])
    .unwrap();
    assert_eq!(
        group::element_to_string(&expected.root().unwrap()),
        root_after
    );
}

#[tokio::test]
async fn files_survive_root_change() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let id = group::create_group(&db, "G", &owner, None).await.unwrap();

    db.put_file(id, &new_file("notes.txt", 4, 1, "h"), i64::MAX, ok)
        .await
        .unwrap();
    group::add_member(&db, id, &owner, &commitment(&unique("carol")), &[])
        .await
        .unwrap();

    assert_eq!(
        db.get_files_per_group(id)
            .await
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect::<Vec<_>>(),
        vec!["notes.txt".to_string()]
    );
}

#[tokio::test]
async fn only_owner_can_add_members() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let intruder = commitment(&unique("intruder"));
    let id = group::create_group(&db, "G", &owner, None).await.unwrap();

    let err = group::add_member(&db, id, &intruder, &intruder, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::NotOwner));
}

#[tokio::test]
async fn cannot_add_same_member_twice() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let id = group::create_group(&db, "G", &owner, None).await.unwrap();

    let err = group::add_member(&db, id, &owner, &owner, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::AlreadyMember));
}

#[tokio::test]
async fn remove_member_renumbers_leaves_and_rotates_the_key() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let bob = commitment(&unique("bob"));
    let carol = commitment(&unique("carol"));
    let id = group::create_group(&db, "G", &owner, Some("aa"))
        .await
        .unwrap();
    group::add_member(&db, id, &owner, &bob, &[(0, "bb".into())])
        .await
        .unwrap();
    group::add_member(&db, id, &owner, &carol, &[(0, "cc".into())])
        .await
        .unwrap();

    // The new key must go to every remaining member.
    let err = group::remove_member(&db, id, &owner, &bob, 1, &[(owner.clone(), "a1".into())])
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
    // Only the owner can remove, and not themselves.
    let keys = vec![
        (owner.clone(), "a1".to_string()),
        (carol.clone(), "c1".to_string()),
    ];
    assert!(matches!(
        group::remove_member(&db, id, &carol, &bob, 1, &keys).await,
        Err(AppError::NotOwner)
    ));
    assert!(matches!(
        group::remove_member(&db, id, &owner, &owner, 1, &keys).await,
        Err(AppError::BadRequest(_))
    ));
    // The epoch must be the next one.
    assert!(matches!(
        group::remove_member(&db, id, &owner, &bob, 5, &keys).await,
        Err(AppError::Conflict)
    ));

    let root = group::remove_member(&db, id, &owner, &bob, 1, &keys)
        .await
        .unwrap();
    assert_eq!(
        db.get_members(id).await.unwrap(),
        vec![owner.clone(), carol.clone()]
    );
    let expected = SemaphoreGroup::new(&[
        group::commitment_to_element(&owner).unwrap(),
        group::commitment_to_element(&carol).unwrap(),
    ])
    .unwrap();
    assert_eq!(group::element_to_string(&expected.root().unwrap()), root);

    let row = db.get_group(id).await.unwrap().unwrap();
    assert_eq!(row.key_epoch, 1);
    assert_eq!(row.merkle_root.as_deref(), Some(root.as_str()));
    assert_eq!(
        db.get_wrapped_keys(id, &carol).await.unwrap(),
        vec![(0, "cc".to_string()), (1, "c1".to_string())]
    );
    assert!(db.get_wrapped_keys(id, &bob).await.unwrap().is_empty());
    assert!(matches!(
        group::remove_member(&db, id, &owner, &bob, 2, &keys).await,
        Err(AppError::NotMember)
    ));

    // A new member after the removal gets a leaf at the end.
    let dave = commitment(&unique("dave"));
    group::add_member(
        &db,
        id,
        &owner,
        &dave,
        &[(0, "d0".into()), (1, "d1".into())],
    )
    .await
    .unwrap();
    assert_eq!(db.get_members(id).await.unwrap(), vec![owner, carol, dave]);
}

#[tokio::test]
async fn stale_root_is_a_conflict() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let id = group::create_group(&db, "G", &owner, None).await.unwrap();
    let err = db
        .insert_member(id, &commitment(&unique("x")), 1, Some("123"), "456", &[])
        .await
        .unwrap_err();
    assert!(matches!(err, DbError::Conflict));
}

#[tokio::test]
async fn files_need_the_next_version_and_the_write_token() {
    let db = db().await;
    let owner = commitment(&unique("owner"));
    let id = group::create_group(&db, "G", &owner, None).await.unwrap();
    let mine = common::write_token_hash("my-token");

    // A new file starts at version 1.
    assert!(matches!(
        db.put_file(id, &new_file("a", 10, 2, &mine), i64::MAX, ok)
            .await,
        Err(DbError::StaleVersion)
    ));
    db.put_file(id, &new_file("a", 10, 1, &mine), i64::MAX, ok)
        .await
        .unwrap();
    db.put_file(id, &new_file("b", 5, 1, &mine), i64::MAX, ok)
        .await
        .unwrap();

    // Replacing it needs version 2 and the token.
    let mut v2 = new_file("a", 7, 2, &mine);
    assert!(matches!(
        db.put_file(id, &v2, i64::MAX, ok).await,
        Err(DbError::WrongWriteToken)
    ));
    v2.write_token = Some("someone-elses-token");
    assert!(matches!(
        db.put_file(id, &v2, i64::MAX, ok).await,
        Err(DbError::WrongWriteToken)
    ));
    v2.write_token = Some("my-token");
    db.put_file(id, &v2, i64::MAX, ok).await.unwrap();
    // The same version twice is stale.
    assert!(matches!(
        db.put_file(id, &v2, i64::MAX, ok).await,
        Err(DbError::StaleVersion)
    ));

    assert_eq!(db.group_usage(id).await.unwrap(), 12);
    assert_eq!(db.get_file(id, "a").await.unwrap().unwrap().version, 2);

    // Quota: replacing "a" (7 bytes) with 9 needs 14 in total.
    let mut v3 = new_file("a", 9, 3, &mine);
    v3.write_token = Some("my-token");
    assert!(matches!(
        db.put_file(id, &v3, 13, ok).await,
        Err(DbError::QuotaExceeded)
    ));
    db.put_file(id, &v3, 14, ok).await.unwrap();

    // If storing the content fails, nothing is recorded.
    let mut v4 = new_file("a", 1, 4, &mine);
    v4.write_token = Some("my-token");
    let failing = || async { Err(std::io::Error::other("disk full")) };
    assert!(matches!(
        db.put_file(id, &v4, i64::MAX, failing).await,
        Err(DbError::Io(_))
    ));
    assert_eq!(db.get_file(id, "a").await.unwrap().unwrap().version, 3);

    // Deleting needs the token too (or no token: the owner, checked by the API).
    assert!(matches!(
        db.delete_file(id, "a", Some("wrong")).await,
        Err(DbError::WrongWriteToken)
    ));
    assert!(db.delete_file(id, "a", Some("my-token")).await.unwrap());
    assert!(!db.delete_file(id, "a", Some("my-token")).await.unwrap());
    assert!(db.delete_file(id, "b", None).await.unwrap());
    assert!(db.get_file(id, "a").await.unwrap().is_none());
}

#[test]
fn tree_depth_matches_semaphore() {
    for n in 1..=40usize {
        let leaves: Vec<_> = (0..n)
            .map(|i| group::commitment_to_element(&(i + 1).to_string()).unwrap())
            .collect();
        let tree = SemaphoreGroup::new(&leaves).unwrap();
        assert_eq!(
            common::tree_depth(n),
            (tree.depth() as u16).max(1),
            "{n} members"
        );
    }
}
