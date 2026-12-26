//! PostgreSQL access through a connection pool (deadpool-postgres), so
//! requests don't wait for each other on a single connection.
//!
//! Changes to a group's tree (add / remove a member) lock the group's row and
//! check that its Merkle root is still the one the change was computed from.
//! If another change got there first, they fail with [`DbError::Conflict`]
//! and the client retries.

use std::fmt;
use std::future::Future;

use deadpool_postgres::{Manager, ManagerConfig, Pool, PoolError, RecyclingMethod};
use tokio_postgres::NoTls;

use crate::config::DbConfig;

/// A group row as stored in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: i32,
    pub name: String,
    /// Current Merkle root (decimal string). `None` while the group has no members.
    pub merkle_root: Option<String>,
    pub owner_commitment: String,
    /// Epoch of the current group key (bumped every time a member is removed).
    pub key_epoch: i32,
}

/// A stored file (its content lives on disk, see `crate::files`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    pub name: String,
    pub size: i64,
    pub key_epoch: i32,
    pub version: i32,
}

/// A file being uploaded (see [`Database::put_file`]).
pub struct NewFile<'a> {
    pub name: &'a str,
    pub size: i64,
    pub key_epoch: i32,
    pub version: i32,
    pub write_token_hash: &'a str,
    /// The current write token, to replace an existing file.
    pub write_token: Option<&'a str>,
}

#[derive(Debug)]
pub enum DbError {
    Pg(tokio_postgres::Error),
    Pool(PoolError),
    /// The group changed while the request was being processed.
    Conflict,
    /// The upload isn't the next version of the file.
    StaleVersion,
    /// The write token doesn't match the file's.
    WrongWriteToken,
    /// The group would go over `max_group_bytes`.
    QuotaExceeded,
    /// Storing the file on disk failed (nothing was written to the database).
    Io(std::io::Error),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Pg(e) => write!(f, "{e}"),
            DbError::Pool(e) => write!(f, "connection pool: {e}"),
            DbError::Conflict => write!(f, "the group changed meanwhile"),
            DbError::StaleVersion => write!(f, "the file changed meanwhile"),
            DbError::WrongWriteToken => write!(f, "wrong write token"),
            DbError::QuotaExceeded => write!(f, "group over its quota"),
            DbError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<tokio_postgres::Error> for DbError {
    fn from(e: tokio_postgres::Error) -> Self {
        DbError::Pg(e)
    }
}

impl From<PoolError> for DbError {
    fn from(e: PoolError) -> Self {
        DbError::Pool(e)
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// Bump this whenever `create_db` changes, so existing databases get upgraded.
/// 1: identities, groups, members, files, nullifiers, public keys.
/// 2: key epochs (`group_key`), file sizes.
/// 3: file versions and write tokens.
pub const SCHEMA_VERSION: i32 = 3;

const GROUP_COLUMNS: &str = "id, name, merkle_root, owner_commitment, key_epoch";

fn group_row(r: &tokio_postgres::Row) -> GroupRow {
    GroupRow {
        id: r.get(0),
        name: r.get(1),
        merkle_root: r.get(2),
        owner_commitment: r.get(3),
        key_epoch: r.get(4),
    }
}

const FILE_COLUMNS: &str = "file_name, size, key_epoch, version";

fn file_row(r: &tokio_postgres::Row) -> FileRow {
    FileRow {
        name: r.get(0),
        size: r.get(1),
        key_epoch: r.get(2),
        version: r.get(3),
    }
}

/// Cheap to clone: every clone shares the same pool.
#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    /// Connects to Postgres. `pool_size` connections are kept open.
    pub async fn new(env: &DbConfig) -> DbResult<Self> {
        let mut pg = tokio_postgres::Config::new();
        pg.host(&env.host)
            .port(env.port)
            .dbname(&env.name)
            .user(&env.user)
            .password(&env.password);
        let manager = Manager::from_config(
            pg,
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .max_size(env.pool_size)
            .build()
            .expect("valid pool configuration");
        let db = Database { pool };
        // Fail now, not on the first request, if the database is unreachable.
        drop(db.pool.get().await?);
        Ok(db)
    }

    async fn client(&self) -> DbResult<deadpool_postgres::Object> {
        Ok(self.pool.get().await?)
    }

    /// Creates or upgrades the tables. Does nothing if the schema is already
    /// at [`SCHEMA_VERSION`], so it takes no table locks on a running database.
    pub async fn create_db(&self) -> DbResult<()> {
        let mut client = self.client().await?;
        // Concurrent `CREATE TABLE IF NOT EXISTS` can race in Postgres
        // (duplicate key in pg_class), so serialize schema creation with
        // a transaction-scoped advisory lock.
        let tx = client.transaction().await?;
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock(7426001);
             CREATE TABLE IF NOT EXISTS zkbox_schema (version INTEGER NOT NULL);",
        )
        .await?;
        let version: i32 = tx
            .query_one("SELECT COALESCE(MAX(version), 0) FROM zkbox_schema", &[])
            .await?
            .get(0);
        if version >= SCHEMA_VERSION {
            tx.commit().await?;
            return Ok(());
        }
        tx.batch_execute(
            "

            -- Identities registered in the CLI. Only the Semaphore identity
            -- commitment is stored; the private key never leaves the user's machine.
            CREATE TABLE IF NOT EXISTS identity (
                id SERIAL PRIMARY KEY,
                commitment TEXT NOT NULL UNIQUE
            );

            -- Groups are identified by a stable id. The Merkle root changes
            -- every time a member is added or removed, so it is NOT used as a key.
            CREATE TABLE IF NOT EXISTS group_ (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                merkle_root TEXT,
                owner_commitment TEXT NOT NULL REFERENCES identity(commitment)
            );

            -- Leaves of each group's Merkle tree, in order (0, 1, 2...).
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

            -- Older versions kept a single key per member here; see group_key.
            ALTER TABLE group_member ADD COLUMN IF NOT EXISTS wrapped_key TEXT;

            -- Epoch of the group's current key: +1 every time a member is removed.
            ALTER TABLE group_ ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;

            -- Each group key (one per epoch) encrypted for each member.
            -- The server can't read them.
            CREATE TABLE IF NOT EXISTS group_key (
                group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
                commitment TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                wrapped_key TEXT NOT NULL,
                PRIMARY KEY (group_id, commitment, epoch)
            );
            INSERT INTO group_key (group_id, commitment, epoch, wrapped_key)
                SELECT group_id, commitment, 0, wrapped_key FROM group_member
                WHERE wrapped_key IS NOT NULL
                ON CONFLICT DO NOTHING;

            -- Size (for the group quota) and key epoch of each file.
            ALTER TABLE file ADD COLUMN IF NOT EXISTS size BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE file ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;

            -- Version of each file (+1 on every replace; 0 = before versions)
            -- and the hash of the write token needed to replace or delete it
            -- (NULL for files from before tokens: any member may replace those).
            ALTER TABLE file ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE file ADD COLUMN IF NOT EXISTS write_token_hash TEXT;
            ",
        )
        .await?;
        tx.execute("DELETE FROM zkbox_schema", &[]).await?;
        tx.execute(
            "INSERT INTO zkbox_schema (version) VALUES ($1)",
            &[&SCHEMA_VERSION],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn drop_tables(&self) -> DbResult<()> {
        self.client()
            .await?
            .batch_execute(
                "
            DROP TABLE IF EXISTS used_nullifier;
            DROP TABLE IF EXISTS file;
            DROP TABLE IF EXISTS group_key;
            DROP TABLE IF EXISTS group_member;
            DROP TABLE IF EXISTS group_;
            DROP TABLE IF EXISTS identity;
            DROP TABLE IF EXISTS zkbox_schema;
            ",
            )
            .await?;
        Ok(())
    }

    pub async fn insert_identity(&self, commitment: &str) -> DbResult<()> {
        self.client()
            .await?
            .execute(
                "INSERT INTO identity (commitment) VALUES ($1) ON CONFLICT (commitment) DO NOTHING",
                &[&commitment],
            )
            .await?;
        Ok(())
    }

    /// Registers an identity with its public key (replacing any previous key).
    pub async fn set_public_key(&self, commitment: &str, x: &str, y: &str) -> DbResult<()> {
        self.client()
            .await?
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
        &self,
        commitment: &str,
    ) -> DbResult<Option<Option<(String, String)>>> {
        let row = self
            .client()
            .await?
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

    /// The group keys encrypted for `commitment`, as `(epoch, wrapped key)`.
    pub async fn get_wrapped_keys(
        &self,
        group_id: i32,
        commitment: &str,
    ) -> DbResult<Vec<(i32, String)>> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT epoch, wrapped_key FROM group_key
                 WHERE group_id = $1 AND commitment = $2 ORDER BY epoch",
                &[&group_id, &commitment],
            )
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// Creates an empty group and returns its id.
    pub async fn insert_group(&self, name: &str, owner_commitment: &str) -> DbResult<i32> {
        let row = self
            .client()
            .await?
            .query_one(
                "INSERT INTO group_ (name, owner_commitment) VALUES ($1, $2) RETURNING id",
                &[&name, &owner_commitment],
            )
            .await?;
        Ok(row.get(0))
    }

    pub async fn get_group(&self, group_id: i32) -> DbResult<Option<GroupRow>> {
        let row = self
            .client()
            .await?
            .query_opt(
                &format!("SELECT {GROUP_COLUMNS} FROM group_ WHERE id = $1"),
                &[&group_id],
            )
            .await?;
        Ok(row.as_ref().map(group_row))
    }

    /// Groups owned by the given identity.
    pub async fn get_my_groups(&self, owner_commitment: &str) -> DbResult<Vec<GroupRow>> {
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT {GROUP_COLUMNS} FROM group_ WHERE owner_commitment = $1 ORDER BY id"
                ),
                &[&owner_commitment],
            )
            .await?;
        Ok(rows.iter().map(group_row).collect())
    }

    /// Groups the given identity is a member of (including the ones it owns).
    pub async fn get_groups_with_member(&self, commitment: &str) -> DbResult<Vec<GroupRow>> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT g.id, g.name, g.merkle_root, g.owner_commitment, g.key_epoch
                 FROM group_ g JOIN group_member m ON m.group_id = g.id
                 WHERE m.commitment = $1 ORDER BY g.id",
                &[&commitment],
            )
            .await?;
        Ok(rows.iter().map(group_row).collect())
    }

    /// Marks a proof nullifier as used. Returns `false` if it was already used.
    pub async fn use_nullifier(&self, nullifier: &str) -> DbResult<bool> {
        let inserted = self
            .client()
            .await?
            .execute(
                "INSERT INTO used_nullifier (nullifier) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&nullifier],
            )
            .await?;
        Ok(inserted == 1)
    }

    /// Members (identity commitments) of a group, ordered by leaf index.
    pub async fn get_members(&self, group_id: i32) -> DbResult<Vec<String>> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT commitment FROM group_member WHERE group_id = $1 ORDER BY leaf_index",
                &[&group_id],
            )
            .await?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Appends a member at `leaf_index`, stores its keys and the new Merkle
    /// root, atomically. `expected_root` is the root the tree had when
    /// `new_root` was computed; if it changed meanwhile, nothing is written.
    pub async fn insert_member(
        &self,
        group_id: i32,
        commitment: &str,
        leaf_index: i32,
        expected_root: Option<&str>,
        new_root: &str,
        keys: &[(i32, String)],
    ) -> DbResult<()> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        lock_group(&tx, group_id, expected_root, None).await?;
        tx.execute(
            "INSERT INTO group_member (group_id, commitment, leaf_index) VALUES ($1, $2, $3)",
            &[&group_id, &commitment, &leaf_index],
        )
        .await?;
        for (epoch, key) in keys {
            tx.execute(
                "INSERT INTO group_key (group_id, commitment, epoch, wrapped_key)
                 VALUES ($1, $2, $3, $4)",
                &[&group_id, &commitment, epoch, key],
            )
            .await?;
        }
        tx.execute(
            "UPDATE group_ SET merkle_root = $1 WHERE id = $2",
            &[&new_root, &group_id],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Removes a member, renumbers the leaves after it, stores the new root,
    /// moves the group to `new_epoch` and saves the new key for each
    /// remaining member, atomically (same `expected_root` check as
    /// [`Self::insert_member`], plus the current epoch must be `new_epoch - 1`).
    pub async fn remove_member(
        &self,
        group_id: i32,
        commitment: &str,
        expected_root: &str,
        new_root: Option<&str>,
        new_epoch: i32,
        keys: &[(String, String)],
    ) -> DbResult<()> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        lock_group(&tx, group_id, Some(expected_root), Some(new_epoch - 1)).await?;

        let row = tx
            .query_opt(
                "DELETE FROM group_member WHERE group_id = $1 AND commitment = $2
                 RETURNING leaf_index",
                &[&group_id, &commitment],
            )
            .await?
            .ok_or(DbError::Conflict)?;
        let removed: i32 = row.get(0);
        // Shift the following leaves down by one. Done in two steps (through
        // negative numbers) so the UNIQUE (group_id, leaf_index) constraint
        // never sees two rows with the same index.
        tx.execute(
            "UPDATE group_member SET leaf_index = -leaf_index
             WHERE group_id = $1 AND leaf_index > $2",
            &[&group_id, &removed],
        )
        .await?;
        tx.execute(
            "UPDATE group_member SET leaf_index = -leaf_index - 1
             WHERE group_id = $1 AND leaf_index < 0",
            &[&group_id],
        )
        .await?;
        tx.execute(
            "DELETE FROM group_key WHERE group_id = $1 AND commitment = $2",
            &[&group_id, &commitment],
        )
        .await?;
        for (member, key) in keys {
            tx.execute(
                "INSERT INTO group_key (group_id, commitment, epoch, wrapped_key)
                 VALUES ($1, $2, $3, $4)",
                &[&group_id, member, &new_epoch, key],
            )
            .await?;
        }
        tx.execute(
            "UPDATE group_ SET merkle_root = $1, key_epoch = $2 WHERE id = $3",
            &[&new_root, &new_epoch, &group_id],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Number of members of a group.
    pub async fn member_count(&self, group_id: i32) -> DbResult<usize> {
        let row = self
            .client()
            .await?
            .query_one(
                "SELECT COUNT(*) FROM group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?;
        Ok(row.get::<_, i64>(0) as usize)
    }

    /// Adds a file, or replaces one, all in one transaction with the group's
    /// row locked, so concurrent uploads can't get past the quota or skip a
    /// version:
    ///
    /// - the group must still be at `file.key_epoch`;
    /// - a new file must be version 1; a replacement, the current version + 1,
    ///   with the current write token (unless the file predates tokens);
    /// - the group's files, with this one, must fit in `max_group_bytes`.
    ///
    /// `store` puts the content on disk; it runs before the commit, so if it
    /// fails nothing is recorded.
    pub async fn put_file<F, Fut>(
        &self,
        group_id: i32,
        file: &NewFile<'_>,
        max_group_bytes: i64,
        store: F,
    ) -> DbResult<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::io::Result<()>>,
    {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let epoch: i32 = tx
            .query_opt(
                "SELECT key_epoch FROM group_ WHERE id = $1 FOR UPDATE",
                &[&group_id],
            )
            .await?
            .ok_or(DbError::Conflict)?
            .get(0);
        if epoch != file.key_epoch {
            return Err(DbError::Conflict);
        }

        let current = tx
            .query_opt(
                "SELECT version, write_token_hash FROM file
                 WHERE group_id = $1 AND file_name = $2",
                &[&group_id, &file.name],
            )
            .await?;
        match current {
            None if file.version != 1 => return Err(DbError::StaleVersion),
            None => {}
            Some(row) => {
                let version: i32 = row.get(0);
                let token_hash: Option<String> = row.get(1);
                if file.version != version + 1 {
                    return Err(DbError::StaleVersion);
                }
                if let Some(hash) = token_hash
                    && file.write_token.map(common::write_token_hash).as_deref()
                        != Some(hash.as_str())
                {
                    return Err(DbError::WrongWriteToken);
                }
            }
        }

        let used: i64 = tx
            .query_one(
                "SELECT COALESCE(SUM(size), 0)::BIGINT FROM file
                 WHERE group_id = $1 AND file_name <> $2",
                &[&group_id, &file.name],
            )
            .await?
            .get(0);
        if used + file.size > max_group_bytes {
            return Err(DbError::QuotaExceeded);
        }

        tx.execute(
            "INSERT INTO file (file_name, group_id, size, key_epoch, version, write_token_hash)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (group_id, file_name) DO UPDATE SET
                size = EXCLUDED.size, key_epoch = EXCLUDED.key_epoch,
                version = EXCLUDED.version, write_token_hash = EXCLUDED.write_token_hash",
            &[
                &file.name,
                &group_id,
                &file.size,
                &file.key_epoch,
                &file.version,
                &file.write_token_hash,
            ],
        )
        .await?;
        store().await.map_err(DbError::Io)?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_file(&self, group_id: i32, file_name: &str) -> DbResult<Option<FileRow>> {
        let row = self
            .client()
            .await?
            .query_opt(
                &format!("SELECT {FILE_COLUMNS} FROM file WHERE group_id = $1 AND file_name = $2"),
                &[&group_id, &file_name],
            )
            .await?;
        Ok(row.as_ref().map(file_row))
    }

    /// Deletes a file. With `write_token`, it must be the file's (files from
    /// before tokens accept any); without it, the caller must already have
    /// proved to be the group owner. Returns `false` if there was no such file.
    pub async fn delete_file(
        &self,
        group_id: i32,
        file_name: &str,
        write_token: Option<&str>,
    ) -> DbResult<bool> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let Some(row) = tx
            .query_opt(
                "SELECT write_token_hash FROM file
                 WHERE group_id = $1 AND file_name = $2 FOR UPDATE",
                &[&group_id, &file_name],
            )
            .await?
        else {
            return Ok(false);
        };
        let token_hash: Option<String> = row.get(0);
        if let (Some(token), Some(hash)) = (write_token, token_hash)
            && common::write_token_hash(token) != hash
        {
            return Err(DbError::WrongWriteToken);
        }
        tx.execute(
            "DELETE FROM file WHERE group_id = $1 AND file_name = $2",
            &[&group_id, &file_name],
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn get_files_per_group(&self, group_id: i32) -> DbResult<Vec<FileRow>> {
        let rows = self
            .client()
            .await?
            .query(
                &format!("SELECT {FILE_COLUMNS} FROM file WHERE group_id = $1 ORDER BY file_name"),
                &[&group_id],
            )
            .await?;
        Ok(rows.iter().map(file_row).collect())
    }

    /// Bytes used by a group's files.
    pub async fn group_usage(&self, group_id: i32) -> DbResult<i64> {
        let row = self
            .client()
            .await?
            .query_one(
                "SELECT COALESCE(SUM(size), 0)::BIGINT FROM file WHERE group_id = $1",
                &[&group_id],
            )
            .await?;
        Ok(row.get(0))
    }
}

/// Locks the group's row for the rest of the transaction and checks it is
/// still in the state the change was computed from.
async fn lock_group(
    tx: &deadpool_postgres::Transaction<'_>,
    group_id: i32,
    expected_root: Option<&str>,
    expected_epoch: Option<i32>,
) -> DbResult<()> {
    let row = tx
        .query_opt(
            "SELECT merkle_root, key_epoch FROM group_ WHERE id = $1 FOR UPDATE",
            &[&group_id],
        )
        .await?
        .ok_or(DbError::Conflict)?;
    let root: Option<String> = row.get(0);
    let epoch: i32 = row.get(1);
    if root.as_deref() != expected_root || expected_epoch.is_some_and(|e| e != epoch) {
        return Err(DbError::Conflict);
    }
    Ok(())
}
