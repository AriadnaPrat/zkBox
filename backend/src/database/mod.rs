use postgres::{Client, NoTls};
use crate::env::Config;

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

    pub fn new() -> Self {
        let env_config = Config::from_env().expect("Failed to load environment variables");
        let connection_string = format!(
            "host={} port={} dbname={} user={} password={}",
            env_config.host,
            env_config.port,
            env_config.name,
            env_config.user,
            env_config.password
        );
        let client = Client::connect(&connection_string, NoTls).expect("Unable database connection");
        Database { client }
    }

    pub fn create_db(&mut self) -> Result<(), postgres::Error> {
        // Concurrent `CREATE TABLE IF NOT EXISTS` can race in Postgres
        // (duplicate key in pg_class), so serialize schema creation with
        // a transaction-scoped advisory lock.
        let mut tx = self.client.transaction()?;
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
            ",
        )?;
        tx.commit()
    }

    pub fn drop_tables(&mut self) -> Result<(), postgres::Error> {
        self.client.batch_execute(
            "
            DROP TABLE IF EXISTS file;
            DROP TABLE IF EXISTS group_member;
            DROP TABLE IF EXISTS group_;
            DROP TABLE IF EXISTS identity;
            ",
        )
    }

    pub fn insert_identity(&mut self, commitment: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO identity (commitment) VALUES ($1) ON CONFLICT (commitment) DO NOTHING",
            &[&commitment],
        )?;
        Ok(())
    }

    /// Creates an empty group and returns its id.
    pub fn insert_group(&mut self, name: &str, owner_commitment: &str) -> Result<i32, postgres::Error> {
        let row = self.client.query_one(
            "INSERT INTO group_ (name, owner_commitment) VALUES ($1, $2) RETURNING id",
            &[&name, &owner_commitment],
        )?;
        Ok(row.get(0))
    }

    pub fn get_group(&mut self, group_id: i32) -> Result<Option<GroupRow>, postgres::Error> {
        let row = self.client.query_opt(
            "SELECT id, name, merkle_root, owner_commitment FROM group_ WHERE id = $1",
            &[&group_id],
        )?;
        Ok(row.map(|r| GroupRow {
            id: r.get(0),
            name: r.get(1),
            merkle_root: r.get(2),
            owner_commitment: r.get(3),
        }))
    }

    /// Groups owned by the given identity.
    pub fn get_my_groups(&mut self, owner_commitment: &str) -> Result<Vec<GroupRow>, postgres::Error> {
        let rows = self.client.query(
            "SELECT id, name, merkle_root, owner_commitment FROM group_ WHERE owner_commitment = $1 ORDER BY id",
            &[&owner_commitment],
        )?;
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

    /// Members (identity commitments) of a group, ordered by leaf index.
    pub fn get_members(&mut self, group_id: i32) -> Result<Vec<String>, postgres::Error> {
        let rows = self.client.query(
            "SELECT commitment FROM group_member WHERE group_id = $1 ORDER BY leaf_index",
            &[&group_id],
        )?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Appends a member at `leaf_index` and stores the new Merkle root, atomically.
    pub fn insert_member(
        &mut self,
        group_id: i32,
        commitment: &str,
        leaf_index: i32,
        new_root: &str,
    ) -> Result<(), postgres::Error> {
        let mut tx = self.client.transaction()?;
        tx.execute(
            "INSERT INTO group_member (group_id, commitment, leaf_index) VALUES ($1, $2, $3)",
            &[&group_id, &commitment, &leaf_index],
        )?;
        tx.execute(
            "UPDATE group_ SET merkle_root = $1 WHERE id = $2",
            &[&new_root, &group_id],
        )?;
        tx.commit()
    }

    pub fn insert_file(&mut self, file_name: &str, group_id: i32) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO file (file_name, group_id) VALUES ($1, $2) ON CONFLICT (group_id, file_name) DO NOTHING",
            &[&file_name, &group_id],
        )?;
        Ok(())
    }

    pub fn get_files_per_group(&mut self, group_id: i32) -> Result<Vec<String>, postgres::Error> {
        let rows = self.client.query(
            "SELECT file_name FROM file WHERE group_id = $1 ORDER BY file_name",
            &[&group_id],
        )?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }
}
