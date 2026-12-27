//! Group logic: each group is a Semaphore Merkle tree (LeanIMT) whose leaves
//! are identity commitments. The database stores the leaves in order; the tree
//! is rebuilt from them whenever we need the root or a Merkle proof.

use std::collections::BTreeSet;

use semaphore::group::{Element, Group as SemaphoreGroup};

use crate::database::{Database, GroupRow};
use crate::error::AppError;

/// Parses a decimal commitment string into a Merkle tree leaf (little-endian bytes).
pub fn commitment_to_element(commitment: &str) -> Result<Element, AppError> {
    common::commitment_to_leaf(commitment)
        .ok_or_else(|| AppError::InvalidCommitment(commitment.to_string()))
}

/// Formats a tree node (little-endian bytes) as a decimal string,
/// the same representation Semaphore uses for roots and commitments.
pub fn element_to_string(element: &Element) -> String {
    common::leaf_to_decimal(element)
}

fn semaphore_err(e: impl std::fmt::Debug) -> AppError {
    AppError::Semaphore(format!("{e:?}"))
}

/// The group, if `caller` owns it.
async fn owned_group(db: &Database, id: i32, caller: &str) -> Result<GroupRow, AppError> {
    let group = db.get_group(id).await?.ok_or(AppError::NotFound(id))?;
    if group.owner_commitment != caller {
        return Err(AppError::NotOwner);
    }
    Ok(group)
}

fn tree_of(members: &[String]) -> Result<SemaphoreGroup, AppError> {
    let leaves = members
        .iter()
        .map(|c| commitment_to_element(c))
        .collect::<Result<Vec<_>, _>>()?;
    SemaphoreGroup::new(&leaves).map_err(semaphore_err)
}

fn root_of(tree: &SemaphoreGroup) -> Option<String> {
    tree.root().map(|r| element_to_string(&r))
}

/// Rebuilds the Semaphore group of `group_id` from the stored members.
pub async fn load_tree(db: &Database, group_id: i32) -> Result<SemaphoreGroup, AppError> {
    tree_of(&db.get_members(group_id).await?)
}

/// Creates a group owned by `owner_commitment`, with the owner as its first member.
/// Returns the new group id.
pub async fn create_group(
    db: &Database,
    name: &str,
    owner_commitment: &str,
    wrapped_key: Option<&str>,
) -> Result<i32, AppError> {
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
) -> Result<String, AppError> {
    owned_group(db, group_id, caller_commitment).await?;

    let leaf = commitment_to_element(member_commitment)?;
    let mut tree = load_tree(db, group_id).await?;
    if tree.index_of(leaf).is_some() {
        return Err(AppError::AlreadyMember);
    }
    let old_root = root_of(&tree);

    let leaf_index = tree.size() as i32;
    tree.add_member(leaf).map_err(semaphore_err)?;
    let root =
        root_of(&tree).ok_or_else(|| AppError::Semaphore("empty tree after insert".into()))?;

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
) -> Result<String, AppError> {
    let group = owned_group(db, group_id, caller_commitment).await?;
    if member_commitment == group.owner_commitment {
        return Err(AppError::BadRequest(
            "the owner can't remove themselves".into(),
        ));
    }

    let members = db.get_members(group_id).await?;
    if !members.iter().any(|m| m == member_commitment) {
        return Err(AppError::NotMember);
    }
    let old_root = group
        .merkle_root
        .ok_or_else(|| AppError::Semaphore("group without root".into()))?;
    let remaining: Vec<String> = members
        .into_iter()
        .filter(|m| m != member_commitment)
        .collect();

    // The new key must reach every remaining member and nobody else.
    let wanted: BTreeSet<&str> = remaining.iter().map(String::as_str).collect();
    let given: BTreeSet<&str> = keys.iter().map(|(m, _)| m.as_str()).collect();
    if wanted != given || keys.len() != remaining.len() {
        return Err(AppError::BadRequest(
            "the new key must be wrapped once for every remaining member".into(),
        ));
    }
    if new_epoch != group.key_epoch + 1 {
        return Err(AppError::Conflict);
    }

    // The owner always remains, so the tree is never empty.
    let root = root_of(&tree_of(&remaining)?)
        .ok_or_else(|| AppError::Semaphore("empty tree after removal".into()))?;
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
