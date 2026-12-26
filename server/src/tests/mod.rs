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
        let mut db = Database::new()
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
        let mut db = Database::new()
            .await
            .expect("Unable to connect to database");
        assert!(db.create_db().await.is_ok());
        // Idempotent
        assert!(db.create_db().await.is_ok());
    }

    #[tokio::test]
    async fn create_group_adds_owner_as_member() {
        let mut db = db().await;
        let owner = commitment(&unique("owner"));

        let id = group::create_group(&mut db, "Test Group", &owner, None)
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
        let mut db = db().await;
        let owner = commitment(&unique("owner"));
        let bob = commitment(&unique("bob"));

        let id = group::create_group(&mut db, "G", &owner, None)
            .await
            .unwrap();
        let root_before = db
            .get_group(id)
            .await
            .unwrap()
            .unwrap()
            .merkle_root
            .unwrap();

        let root_after = group::add_member(&mut db, id, &owner, &bob, None)
            .await
            .unwrap();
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
        let mut db = db().await;
        let owner = commitment(&unique("owner"));
        let id = group::create_group(&mut db, "G", &owner, None)
            .await
            .unwrap();

        db.insert_file("notes.txt", id).await.unwrap();
        group::add_member(&mut db, id, &owner, &commitment(&unique("carol")), None)
            .await
            .unwrap();

        assert_eq!(
            db.get_files_per_group(id).await.unwrap(),
            vec!["notes.txt".to_string()]
        );
    }

    #[tokio::test]
    async fn only_owner_can_add_members() {
        let mut db = db().await;
        let owner = commitment(&unique("owner"));
        let intruder = commitment(&unique("intruder"));
        let id = group::create_group(&mut db, "G", &owner, None)
            .await
            .unwrap();

        let err = group::add_member(&mut db, id, &intruder, &intruder, None)
            .await
            .unwrap_err();
        assert!(matches!(err, GroupError::NotOwner));
    }

    #[tokio::test]
    async fn cannot_add_same_member_twice() {
        let mut db = db().await;
        let owner = commitment(&unique("owner"));
        let id = group::create_group(&mut db, "G", &owner, None)
            .await
            .unwrap();

        let err = group::add_member(&mut db, id, &owner, &owner, None)
            .await
            .unwrap_err();
        assert!(matches!(err, GroupError::AlreadyMember));
    }
}
