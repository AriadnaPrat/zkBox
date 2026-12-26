//! Group logic: each group is a Semaphore Merkle tree (LeanIMT) whose leaves
//! are identity commitments. The database stores the leaves in order; the tree
//! is rebuilt from them whenever we need the root or a Merkle proof.

use std::fmt;

use num_bigint::BigUint;
use semaphore::group::{ELEMENT_SIZE, Element, Group as SemaphoreGroup};

use crate::database::{Database, DbError};

#[derive(Debug)]
pub enum GroupError {
    Db(DbError),
    Semaphore(String),
    InvalidCommitment(String),
    NotFound(i32),
    NotOwner,
    AlreadyMember,
    NotMember,
    /// The group changed (another member was added or removed) while this
    /// request was being processed. The client should fetch it and retry.
    Conflict,
    /// The Semaphore proof is malformed, doesn't match the request or doesn't verify.
    InvalidProof(String),
    /// The proof's nullifier was already used (replayed proof).
    ProofReused,
    /// A malformed request (bad name, bad key...).
    BadRequest(String),
    /// No identity registered with this commitment.
    UnknownIdentity(String),
    InvalidFileName(String),
    FileNotFound(String),
    /// A file over the size limit, or a group over its quota.
    TooLarge(String),
    Io(std::io::Error),
}

impl From<std::io::Error> for GroupError {
    fn from(e: std::io::Error) -> Self {
        GroupError::Io(e)
    }
}

impl From<DbError> for GroupError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Conflict => GroupError::Conflict,
            e => GroupError::Db(e),
        }
    }
}

impl fmt::Display for GroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupError::InvalidProof(e) => write!(f, "invalid proof: {e}"),
            GroupError::ProofReused => write!(f, "this proof was already used"),
            GroupError::BadRequest(m) => write!(f, "bad request: {m}"),
            GroupError::UnknownIdentity(c) => write!(f, "unknown identity: {c}"),
            GroupError::InvalidFileName(n) => write!(f, "invalid file name: {n}"),
            GroupError::FileNotFound(n) => write!(f, "file not found: {n}"),
            GroupError::TooLarge(m) => write!(f, "too large: {m}"),
            GroupError::Io(e) => write!(f, "io error: {e}"),
            GroupError::Db(e) => write!(f, "database error: {e}"),
            GroupError::Semaphore(e) => write!(f, "semaphore error: {e}"),
            GroupError::InvalidCommitment(c) => write!(f, "invalid commitment: {c}"),
            GroupError::NotFound(id) => write!(f, "group {id} not found"),
            GroupError::NotOwner => write!(f, "only the group owner can do this"),
            GroupError::AlreadyMember => write!(f, "identity is already a member"),
            GroupError::NotMember => write!(f, "identity is not a member of this group"),
            // Same wording as a stale proof, so clients refetch and retry.
            GroupError::Conflict => write!(
                f,
                "the group changed meanwhile (another Merkle root), try again"
            ),
        }
    }
}

impl std::error::Error for GroupError {}

impl From<tokio_postgres::Error> for GroupError {
    fn from(e: tokio_postgres::Error) -> Self {
        GroupError::Db(DbError::Pg(e))
    }
}

/// Parses a decimal commitment string into a Merkle tree leaf (little-endian bytes).
pub fn commitment_to_element(commitment: &str) -> Result<Element, GroupError> {
    let value: BigUint = commitment
        .parse()
        .map_err(|_| GroupError::InvalidCommitment(commitment.to_string()))?;
    let bytes = value.to_bytes_le();
    if bytes.len() > ELEMENT_SIZE {
        return Err(GroupError::InvalidCommitment(commitment.to_string()));
    }
    let mut element = [0u8; ELEMENT_SIZE];
    element[..bytes.len()].copy_from_slice(&bytes);
    Ok(element)
}

/// Formats a tree node (little-endian bytes) as a decimal string,
/// the same representation Semaphore uses for roots and commitments.
pub fn element_to_string(element: &Element) -> String {
    BigUint::from_bytes_le(element).to_string()
}

fn tree_of(members: &[String]) -> Result<SemaphoreGroup, GroupError> {
    let leaves = members
        .iter()
        .map(|c| commitment_to_element(c))
        .collect::<Result<Vec<_>, _>>()?;
    SemaphoreGroup::new(&leaves).map_err(|e| GroupError::Semaphore(format!("{e:?}")))
}

fn root_of(tree: &SemaphoreGroup) -> Option<String> {
    tree.root().map(|r| element_to_string(&r))
}

/// Rebuilds the Semaphore group of `group_id` from the stored members.
pub async fn load_tree(db: &Database, group_id: i32) -> Result<SemaphoreGroup, GroupError> {
    tree_of(&db.get_members(group_id).await?)
}

/// Creates a group owned by `owner_commitment`, with the owner as its first member.
/// Returns the new group id.
pub async fn create_group(
    db: &Database,
    name: &str,
    owner_commitment: &str,
    wrapped_key: Option<&str>,
) -> Result<i32, GroupError> {
    // Validate before touching the database.
    commitment_to_element(owner_commitment)?;

    db.insert_identity(owner_commitment).await?;
    let group_id = db.insert_group(name, owner_commitment).await?;
    let keys: Vec<(i32, String)> = wrapped_key
        .map(|k| (0, k.to_string()))
        .into_iter()
        .collect();
    add_member(db, group_id, owner_commitment, owner_commitment, &keys).await?;
    Ok(group_id)
}

/// Adds `member_commitment` to the group with its wrapped keys
/// (`(epoch, key)`). Only the owner may add members. Returns the new Merkle root.
///
/// `caller_commitment` must already be authenticated by the API layer
/// (by verifying a one-leaf Semaphore proof made with the owner's identity).
pub async fn add_member(
    db: &Database,
    group_id: i32,
    caller_commitment: &str,
    member_commitment: &str,
    keys: &[(i32, String)],
) -> Result<String, GroupError> {
    let group = db
        .get_group(group_id)
        .await?
        .ok_or(GroupError::NotFound(group_id))?;
    if group.owner_commitment != caller_commitment {
        return Err(GroupError::NotOwner);
    }

    let leaf = commitment_to_element(member_commitment)?;
    let mut tree = load_tree(db, group_id).await?;
    if tree.index_of(leaf).is_some() {
        return Err(GroupError::AlreadyMember);
    }
    let old_root = root_of(&tree);

    let leaf_index = tree.size() as i32;
    tree.add_member(leaf)
        .map_err(|e| GroupError::Semaphore(format!("{e:?}")))?;
    let root =
        root_of(&tree).ok_or_else(|| GroupError::Semaphore("empty tree after insert".into()))?;

    db.insert_member(
        group_id,
        member_commitment,
        leaf_index,
        old_root.as_deref(),
        &root,
        keys,
    )
    .await?;
    Ok(root)
}

/// Removes `member_commitment` and moves the group to `new_epoch`, storing
/// the new key for each remaining member (`(member, key)`). Only the owner
/// may remove members, and the owner can't remove themselves.
/// Returns the new Merkle root.
pub async fn remove_member(
    db: &Database,
    group_id: i32,
    caller_commitment: &str,
    member_commitment: &str,
    new_epoch: i32,
    keys: &[(String, String)],
) -> Result<String, GroupError> {
    let group = db
        .get_group(group_id)
        .await?
        .ok_or(GroupError::NotFound(group_id))?;
    if group.owner_commitment != caller_commitment {
        return Err(GroupError::NotOwner);
    }
    if member_commitment == group.owner_commitment {
        return Err(GroupError::BadRequest(
            "the owner can't remove themselves".into(),
        ));
    }

    let members = db.get_members(group_id).await?;
    if !members.iter().any(|m| m == member_commitment) {
        return Err(GroupError::NotMember);
    }
    let old_root = group
        .merkle_root
        .ok_or_else(|| GroupError::Semaphore("group without root".into()))?;
    let remaining: Vec<String> = members
        .into_iter()
        .filter(|m| m != member_commitment)
        .collect();

    // The new key must reach every remaining member and nobody else.
    let mut wanted: Vec<&str> = remaining.iter().map(String::as_str).collect();
    let mut given: Vec<&str> = keys.iter().map(|(m, _)| m.as_str()).collect();
    wanted.sort_unstable();
    given.sort_unstable();
    if wanted != given {
        return Err(GroupError::BadRequest(
            "the new key must be wrapped once for every remaining member".into(),
        ));
    }
    if new_epoch != group.key_epoch + 1 {
        return Err(GroupError::Conflict);
    }

    // The owner always remains, so the tree is never empty.
    let root = root_of(&tree_of(&remaining)?)
        .ok_or_else(|| GroupError::Semaphore("empty tree after removal".into()))?;
    db.remove_member(
        group_id,
        member_commitment,
        &old_root,
        Some(&root),
        new_epoch,
        keys,
    )
    .await?;
    Ok(root)
}
