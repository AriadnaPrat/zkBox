#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use crate::database::Database;
    use crate::env::Config;
    use crate::group::{self, GroupError};
    use semaphore::group::Group as SemaphoreGroup;
    use semaphore::identity::Identity;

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
        let db = Database::new()
            .await
            .expect("Unable to connect to database");
        db.create_db()
            .await
            .expect("Failed to create database tables");
        db
    }

    // ---------- no database needed ----------

    #[test]
    fn env_test() {
        let env_config = Config::from_env().expect("Failed to load environment variables");
        assert!(!env_config.host.is_empty());
        assert!(!env_config.user.is_empty());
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
            Err(GroupError::InvalidCommitment(_))
        ));
    }

    // ---------- database ----------

    #[tokio::test]
    async fn create_database() {
        let db = Database::new()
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

        db.insert_file("notes.txt", id, 4, 0).await.unwrap();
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
        assert!(matches!(err, GroupError::NotOwner));
    }

    #[tokio::test]
    async fn cannot_add_same_member_twice() {
        let db = db().await;
        let owner = commitment(&unique("owner"));
        let id = group::create_group(&db, "G", &owner, None).await.unwrap();

        let err = group::add_member(&db, id, &owner, &owner, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, GroupError::AlreadyMember));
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
        assert!(matches!(err, GroupError::BadRequest(_)));
        // Only the owner can remove, and not themselves.
        let keys = vec![
            (owner.clone(), "a1".to_string()),
            (carol.clone(), "c1".to_string()),
        ];
        assert!(matches!(
            group::remove_member(&db, id, &carol, &bob, 1, &keys).await,
            Err(GroupError::NotOwner)
        ));
        assert!(matches!(
            group::remove_member(&db, id, &owner, &owner, 1, &keys).await,
            Err(GroupError::BadRequest(_))
        ));
        // The epoch must be the next one.
        assert!(matches!(
            group::remove_member(&db, id, &owner, &bob, 5, &keys).await,
            Err(GroupError::Conflict)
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
            Err(GroupError::NotMember)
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
        assert!(matches!(err, crate::database::DbError::Conflict));
    }

    #[tokio::test]
    async fn files_track_size_and_can_be_deleted() {
        let db = db().await;
        let owner = commitment(&unique("owner"));
        let id = group::create_group(&db, "G", &owner, None).await.unwrap();
        db.insert_file("a", id, 10, 0).await.unwrap();
        db.insert_file("b", id, 5, 0).await.unwrap();
        db.insert_file("a", id, 7, 1).await.unwrap(); // overwrite
        assert_eq!(db.group_usage(id, "").await.unwrap(), 12);
        assert_eq!(db.group_usage(id, "a").await.unwrap(), 5);
        assert_eq!(db.get_file(id, "a").await.unwrap().unwrap().key_epoch, 1);
        assert!(db.delete_file(id, "a").await.unwrap());
        assert!(!db.delete_file(id, "a").await.unwrap());
        assert!(db.get_file(id, "a").await.unwrap().is_none());
    }
}
