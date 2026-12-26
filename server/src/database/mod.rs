use crate::env::Config;
use tokio_postgres::{Client, Error, NoTls};

/// A group row as stored in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: i32,
    pub name: String,
    /// Current Merkle root (decimal string). `None` while the group has no members.
    pub merkle_root: Option<String>,
    pub owner_commitment: String,
}

pub struct Database {
    client: Client,
}

impl Database {
    /// Connects to Postgres using the DB_* environment variables.
    pub async fn new() -> Result<Self, Error> {
        let env_config = Config::from_env().expect("Failed to load environment variables");
        let connection_string = format!(
            "host={} port={} dbname={} user={} password={}",
            env_config.host, env_config.port, env_config.name, env_config.user, env_config.password
        );
        let (client, connection) = tokio_postgres::connect(&connection_string, NoTls).await?;
        // The connection object drives the socket; it must run in its own task.
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                eprintln!("database connection error: {e}");
            }
        });
        Ok(Database { client })
    }

    pub async fn create_db(&mut self) -> Result<(), Error> {
        // Concurrent `CREATE TABLE IF NOT EXISTS` can race in Postgres
        // (duplicate key in pg_class), so serialize schema creation with
        // a transaction-scoped advisory lock.
        let tx = self.client.transaction().await?;
        tx.batch_execute(
            "
            SELECT pg_advisory_xact_lock(7426001);

            -- Identities registered in the CLI. Only the Semaphore identity
            -- commitment is stored; the private key never leaves the user's machine.
            CREATE TABLE IF NOT EXISTS identity (
                id SERIAL PRIMARY KEY,
                commitment TEXT NOT NULL UNIQUE
            );

            -- Groups are identified by a stable id. The Merkle root changes
            -- every time a member is added, so it is NOT used as a key.
            CREATE TABLE IF NOT EXISTS group_ (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                merkle_root TEXT,
                owner_commitment TEXT NOT NULL REFERENCES identity(commitment)
            );

            -- Leaves of each group's Merkle tree, in insertion order.
            -- Needed to rebuild the tree and generate membership proofs.
            CREATE TABLE IF NOT EXISTS group_member (
                group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
                commitment TEXT NOT NULL,
                leaf_index INTEGER NOT NULL,
                PRIMARY KEY (group_id, commitment),
                UNIQUE (group_id, leaf_index)
            );

            CREATE TABLE IF NOT EXISTS file (
                id SERIAL PRIMARY KEY,
                file_name TEXT NOT NULL,
                group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
                UNIQUE (group_id, file_name)
            );

            -- Nullifiers of every Semaphore proof already accepted.
            -- A proof can only be used once, so a captured proof can't be replayed.
            CREATE TABLE IF NOT EXISTS used_nullifier (
                nullifier TEXT PRIMARY KEY
            );

            -- Public key of each identity (its Poseidon hash is the commitment).
            -- Owners use it to encrypt the group key for new members.
            ALTER TABLE identity ADD COLUMN IF NOT EXISTS public_key_x TEXT;
            ALTER TABLE identity ADD COLUMN IF NOT EXISTS public_key_y TEXT;

            -- Group key encrypted for each member. The server can't read it.
            ALTER TABLE group_member ADD COLUMN IF NOT EXISTS wrapped_key TEXT;
            ",
        )
        .await?;
        tx.commit().await
    }

    pub async fn drop_tables(&mut self) -> Result<(), Error> {
        self.client
            .batch_execute(
                "
            DROP TABLE IF EXISTS used_nullifier;
            DROP TABLE IF EXISTS file;
            DROP TABLE IF EXISTS group_member;
            DROP TABLE IF EXISTS group_;
            DROP TABLE IF EXISTS identity;
            ",
            )
            .await
    }

    pub async fn insert_identity(&mut self, commitment: &str) -> Result<(), Error> {
        self.client
            .execute(
                "INSERT INTO identity (commitment) VALUES ($1) ON CONFLICT (commitment) DO NOTHING",
                &[&commitment],
            )
            .await?;
        Ok(())
    }

    /// Registers an identity with its public key (replacing any previous key).
    pub async fn set_public_key(
        &mut self,
        commitment: &str,
        x: &str,
        y: &str,
    ) -> Result<(), Error> {
        self.client
            .execute(
                "INSERT INTO identity (commitment, public_key_x, public_key_y) VALUES ($1, $2, $3)
             ON CONFLICT (commitment) DO UPDATE
             SET public_key_x = EXCLUDED.public_key_x, public_key_y = EXCLUDED.public_key_y",
                &[&commitment, &x, &y],
            )
            .await?;
        Ok(())
    }

    /// `None` if the identity isn't registered; `Some(None)` if it has no public key yet.
    pub async fn get_public_key(
        &mut self,
        commitment: &str,
    ) -> Result<Option<Option<(String, String)>>, Error> {
        let row = self
            .client
            .query_opt(
                "SELECT public_key_x, public_key_y FROM identity WHERE commitment = $1",
                &[&commitment],
            )
            .await?;
        Ok(row.map(|r| {
            let x: Option<String> = r.get(0);
            let y: Option<String> = r.get(1);
            x.zip(y)
        }))
    }

    /// The group key encrypted for `commitment`, if it is a member.
    pub async fn get_wrapped_key(
        &mut self,
        group_id: i32,
        commitment: &str,
    ) -> Result<Option<String>, Error> {
        let row = self
            .client
            .query_opt(
                "SELECT wrapped_key FROM group_member WHERE group_id = $1 AND commitment = $2",
                &[&group_id, &commitment],
            )
            .await?;
        Ok(row.and_then(|r| r.get(0)))
    }

    /// Creates an empty group and returns its id.
    pub async fn insert_group(&mut self, name: &str, owner_commitment: &str) -> Result<i32, Error> {
        let row = self
            .client
            .query_one(
                "INSERT INTO group_ (name, owner_commitment) VALUES ($1, $2) RETURNING id",
                &[&name, &owner_commitment],
            )
            .await?;
        Ok(row.get(0))
    }

    pub async fn get_group(&mut self, group_id: i32) -> Result<Option<GroupRow>, Error> {
        let row = self
            .client
            .query_opt(
                "SELECT id, name, merkle_root, owner_commitment FROM group_ WHERE id = $1",
                &[&group_id],
            )
            .await?;
        Ok(row.map(|r| GroupRow {
            id: r.get(0),
            name: r.get(1),
            merkle_root: r.get(2),
            owner_commitment: r.get(3),
        }))
    }

    /// Groups owned by the given identity.
    pub async fn get_my_groups(&mut self, owner_commitment: &str) -> Result<Vec<GroupRow>, Error> {
        let rows = self.client.query(
            "SELECT id, name, merkle_root, owner_commitment FROM group_ WHERE owner_commitment = $1 ORDER BY id",
            &[&owner_commitment],
        ).await?;
        Ok(rows
            .into_iter()
            .map(|r| GroupRow {
                id: r.get(0),
                name: r.get(1),
                merkle_root: r.get(2),
                owner_commitment: r.get(3),
            })
            .collect())
    }

    /// Groups the given identity is a member of (including the ones it owns).
    pub async fn get_groups_with_member(
        &mut self,
        commitment: &str,
    ) -> Result<Vec<GroupRow>, Error> {
        let rows = self
            .client
            .query(
                "SELECT g.id, g.name, g.merkle_root, g.owner_commitment
             FROM group_ g JOIN group_member m ON m.group_id = g.id
             WHERE m.commitment = $1 ORDER BY g.id",
                &[&commitment],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| GroupRow {
                id: r.get(0),
                name: r.get(1),
                merkle_root: r.get(2),
                owner_commitment: r.get(3),
            })
            .collect())
    }

    /// Marks a proof nullifier as used. Returns `false` if it was already used.
    pub async fn use_nullifier(&mut self, nullifier: &str) -> Result<bool, Error> {
        let inserted = self
            .client
            .execute(
                "INSERT INTO used_nullifier (nullifier) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&nullifier],
            )
            .await?;
        Ok(inserted == 1)
    }

    /// Members (identity commitments) of a group, ordered by leaf index.
    pub async fn get_members(&mut self, group_id: i32) -> Result<Vec<String>, Error> {
        let rows = self
            .client
            .query(
                "SELECT commitment FROM group_member WHERE group_id = $1 ORDER BY leaf_index",
                &[&group_id],
            )
            .await?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Appends a member at `leaf_index` and stores the new Merkle root, atomically.
    pub async fn insert_member(
        &mut self,
        group_id: i32,
        commitment: &str,
        leaf_index: i32,
        new_root: &str,
        wrapped_key: Option<&str>,
    ) -> Result<(), Error> {
        let tx = self.client.transaction().await?;
        tx.execute(
            "INSERT INTO group_member (group_id, commitment, leaf_index, wrapped_key) VALUES ($1, $2, $3, $4)",
            &[&group_id, &commitment, &leaf_index, &wrapped_key],
        ).await?;
        tx.execute(
            "UPDATE group_ SET merkle_root = $1 WHERE id = $2",
            &[&new_root, &group_id],
        )
        .await?;
        tx.commit().await
    }

    pub async fn insert_file(&mut self, file_name: &str, group_id: i32) -> Result<(), Error> {
        self.client.execute(
            "INSERT INTO file (file_name, group_id) VALUES ($1, $2) ON CONFLICT (group_id, file_name) DO NOTHING",
            &[&file_name, &group_id],
        ).await?;
        Ok(())
    }

    pub async fn get_files_per_group(&mut self, group_id: i32) -> Result<Vec<String>, Error> {
        let rows = self
            .client
            .query(
                "SELECT file_name FROM file WHERE group_id = $1 ORDER BY file_name",
                &[&group_id],
            )
            .await?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }
}
