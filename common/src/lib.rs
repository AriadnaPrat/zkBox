//! Types shared between `cli` and `server`.
//!
//! Everything that travels between client and server (groups, commitments,
//! proofs...) should be defined here, exactly once.
//!
//! Commitments, public keys and Merkle roots always travel as decimal
//! numbers, the same way Semaphore represents them.
//!
//! Semaphore proofs travel as the JSON produced by
//! `SemaphoreProof::export()`.

pub mod zkey;

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Merkle tree leaves
// ---------------------------------------------------------------------------

/// A Semaphore tree leaf or node: 32 little-endian bytes
/// (the same as `semaphore::group::Element`).
pub type Leaf = [u8; 32];

/// Decimal commitment -> tree leaf. `None` if it isn't a number that fits.
pub fn commitment_to_leaf(commitment: &str) -> Option<Leaf> {
    if commitment.is_empty() || !commitment.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = commitment.parse::<BigUint>().ok()?.to_bytes_le();
    let mut leaf = [0u8; 32];
    leaf.get_mut(..bytes.len())?.copy_from_slice(&bytes);
    Some(leaf)
}

/// Tree leaf or node -> decimal, the representation Semaphore uses for
/// commitments and roots.
pub fn leaf_to_decimal(leaf: &Leaf) -> String {
    BigUint::from_bytes_le(leaf).to_string()
}

// ---------------------------------------------------------------------------
// Messages bound to each proof
// ---------------------------------------------------------------------------
//
// A Semaphore proof carries a `message` and a `scope` of at most 32 bytes.
// To bind each proof to a single action, the `message` is a digest (hash)
// of that action. So a proof made to upload `a.txt` can't be used to upload
// another file or for any other operation. Client and server compute the message
// with these same functions.

/// 32-hex-character (128-bit) digest of `data`.
pub fn digest32(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))[..32].to_string()
}

/// Message proving the holder of `commitment` publishes this public key.
pub fn register_identity_message(commitment: &str, public_key: &PublicKey) -> String {
    digest32(
        format!(
            "zkbox:identity:{commitment}:{}:{}",
            public_key.x, public_key.y
        )
        .as_bytes(),
    )
}

/// Message proving the holder of `commitment` asks for the groups they're in.
pub fn query_groups_message(commitment: &str) -> String {
    digest32(format!("zkbox:query-groups:{commitment}").as_bytes())
}

/// Message proving the owner wants to create a group with this name
/// (and this encrypted group key for themselves).
pub fn create_group_message(name: &str, wrapped_key: &str) -> String {
    digest32(format!("zkbox:create-group:{name}:{wrapped_key}").as_bytes())
}

/// Message proving the group owner wants to add `member`, with every
/// group key (one per epoch) encrypted for them.
pub fn add_member_message(group_id: i32, member: &str, keys: &[WrappedKey]) -> String {
    let keys: String = keys
        .iter()
        .map(|k| format!("{}={};", k.epoch, k.key))
        .collect();
    digest32(format!("zkbox:add-member:{group_id}:{member}:{keys}").as_bytes())
}

/// Message proving the group owner wants to remove `member` and move the
/// group to `new_epoch`, with the new key encrypted for each remaining member.
pub fn remove_member_message(
    group_id: i32,
    member: &str,
    new_epoch: i32,
    keys: &[MemberKey],
) -> String {
    let keys: String = keys
        .iter()
        .map(|k| format!("{}={};", k.member, k.key))
        .collect();
    digest32(format!("zkbox:remove-member:{group_id}:{member}:{new_epoch}:{keys}").as_bytes())
}

/// Message proving a member wants to list the files of a group.
pub fn list_files_message(group_id: i32) -> String {
    digest32(format!("zkbox:list-files:{group_id}").as_bytes())
}

/// Message proving a member wants to upload this (already encrypted)
/// content as `version` of the file, encrypted with the key of `key_epoch`
/// and protected by the write token whose hash is `write_token_hash`.
pub fn upload_message(
    group_id: i32,
    file_name: &str,
    key_epoch: i32,
    version: i32,
    write_token_hash: &str,
    content: &[u8],
) -> String {
    let content_hash = hex::encode(Sha256::digest(content));
    digest32(
        format!(
            "zkbox:put:{group_id}:{file_name}:{key_epoch}:{version}:{write_token_hash}:{content_hash}"
        )
        .as_bytes(),
    )
}

/// Hash of a file's write token, as the server stores it (hex SHA-256).
///
/// Whoever uploads a file picks a random secret *write token* and sends only
/// its hash. Replacing or deleting the file later needs the token itself, so
/// other members can't tamper with it, and the token says nothing about who
/// the uploader is.
pub fn write_token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(
        format!("zkbox-write-token:{token}").as_bytes(),
    ))
}

/// Depth of the Semaphore tree of a group with `members` leaves, as used in
/// proofs (never below 1).
pub fn tree_depth(members: usize) -> u16 {
    let mut depth = 0u16;
    while (1usize << depth) < members {
        depth += 1;
    }
    depth.max(1)
}

/// Message proving a member wants to download this file.
pub fn download_message(group_id: i32, file_name: &str) -> String {
    digest32(format!("zkbox:get:{group_id}:{file_name}").as_bytes())
}

/// Message proving a member wants to delete this file.
pub fn delete_file_message(group_id: i32, file_name: &str) -> String {
    digest32(format!("zkbox:delete:{group_id}:{file_name}").as_bytes())
}

/// Checks that a file name is safe to store on disk on any system
/// (no paths, no `..`, no unusual characters, nothing Windows treats specially).
pub fn is_valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        // Windows ignores leading/trailing spaces and trailing dots, which
        // would make two different names the same file (and covers "." / "..").
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !name.ends_with('.')
        && !is_reserved_on_windows(name)
}

/// `CON`, `NUL`, `COM1`... are devices on Windows, with any extension.
fn is_reserved_on_windows(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

// ---------------------------------------------------------------------------
// API requests and responses
// ---------------------------------------------------------------------------

/// Baby Jubjub public key of a Semaphore identity (decimal coordinates).
/// Its Poseidon hash is the identity commitment, so anyone can check that a
/// key belongs to a commitment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKey {
    pub x: String,
    pub y: String,
}

/// A group key encrypted for one member.
///
/// Group keys have **epochs**: the group starts at epoch 0, and every time
/// the owner removes a member a new key (epoch + 1) is made for the members
/// that remain. Files remember the epoch they were encrypted with, so older
/// files stay readable with the older keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrappedKey {
    pub epoch: i32,
    /// Hex of nonce ‖ ciphertext (see the cli's `crypto` module).
    pub key: String,
}

/// The new group key encrypted for one of the remaining members.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberKey {
    pub member: String,
    pub key: String,
}

/// `POST /identity`: publishes the public key of an identity. The proof
/// (one-leaf tree) shows the sender holds the identity, so nobody can
/// register a wrong key for someone else's commitment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterIdentityRequest {
    pub commitment: String,
    pub public_key: PublicKey,
    pub proof: String,
}

/// `GET /identity/{commitment}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityInfo {
    pub commitment: String,
    /// `None` until the identity publishes its key.
    pub public_key: Option<PublicKey>,
}

/// `POST /groups`: creates a group. The proof (one-leaf tree) shows that
/// the sender owns `owner_commitment`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub owner_commitment: String,
    /// Group key (epoch 0) encrypted for the owner.
    pub wrapped_key: String,
    pub proof: String,
}

/// `POST /groups/query`: the groups the sender is a member of.
/// The proof (one-leaf tree) shows the sender holds `commitment`, so only
/// they can list their own groups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryGroupsRequest {
    pub commitment: String,
    pub proof: String,
}

/// `POST /groups/{id}/members`: the owner adds a member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddMemberRequest {
    pub commitment: String,
    /// Every group key, epochs `0..=key_epoch`, encrypted for the new member.
    pub wrapped_keys: Vec<WrappedKey>,
    pub proof: String,
}

/// `POST /groups/{id}/members/remove`: the owner removes a member and
/// rotates the group key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveMemberRequest {
    pub commitment: String,
    /// Must be the group's current `key_epoch + 1`.
    pub new_epoch: i32,
    /// The new key, encrypted for every member that remains (owner included).
    pub wrapped_keys: Vec<MemberKey>,
    pub proof: String,
}

/// A group, as seen by one of its members.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupInfo {
    pub id: i32,
    pub name: String,
    pub merkle_root: Option<String>,
    pub owner_commitment: String,
    /// Member commitments, in tree leaf order.
    pub members: Vec<String>,
    /// Epoch of the key new files must be encrypted with.
    pub key_epoch: i32,
    /// The group keys encrypted for the member who asked, one per epoch.
    pub my_wrapped_keys: Vec<WrappedKey>,
}

/// `POST /groups/{id}/files/list`: a member lists the files (membership proof).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFilesRequest {
    pub proof: String,
}

/// One file of a group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    /// Size of the encrypted content, in bytes.
    pub size: i64,
    pub key_epoch: i32,
    /// 1 for a new file, +1 every time it is replaced (0: uploaded before
    /// versions existed).
    pub version: i32,
}

/// `POST /groups/{id}/files`: a member uploads a new file, or replaces one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadFileRequest {
    pub name: String,
    /// Epoch of the key the content is encrypted with (the current one).
    pub key_epoch: i32,
    /// Must be the current version + 1 (1 for a new file). It is also
    /// authenticated by the encryption, so the server can't change it.
    pub version: i32,
    /// Hash of the write token that will protect this file (see [`write_token_hash`]).
    pub write_token_hash: String,
    /// To replace a file: its current write token.
    pub write_token: Option<String>,
    /// Base64 of the encrypted content.
    pub content: String,
    pub proof: String,
}

/// `POST /groups/{id}/files/download`: a member downloads a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadFileRequest {
    pub name: String,
    pub proof: String,
}

/// `POST /groups/{id}/files/delete`: deletes a file. Either the uploader,
/// with a member proof plus the file's `write_token`, or the group owner,
/// with an identity proof of the owner and no token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteFileRequest {
    pub name: String,
    pub write_token: Option<String>,
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileContent {
    pub name: String,
    pub key_epoch: i32,
    pub version: i32,
    /// Base64 of the encrypted content.
    pub content: String,
}

/// Body of every API error response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wk(epoch: i32, key: &str) -> WrappedKey {
        WrappedKey {
            epoch,
            key: key.into(),
        }
    }

    #[test]
    fn messages_fit_in_a_proof() {
        assert_eq!(create_group_message("g", "k").len(), 32);
        assert_ne!(download_message(1, "a"), download_message(2, "a"));
        assert_ne!(download_message(1, "a"), delete_file_message(1, "a"));
        assert_ne!(
            add_member_message(1, "m", &[wk(0, "k1")]),
            add_member_message(1, "m", &[wk(0, "k2")])
        );
        assert_ne!(
            upload_message(1, "a", 0, 1, "h", b"x"),
            upload_message(1, "a", 1, 1, "h", b"x")
        );
        assert_ne!(
            upload_message(1, "a", 0, 1, "h", b"x"),
            upload_message(1, "a", 0, 2, "h", b"x")
        );
        assert_ne!(
            upload_message(1, "a", 0, 1, "h", b"x"),
            upload_message(1, "a", 0, 1, "i", b"x")
        );
        let keys = [MemberKey {
            member: "a".into(),
            key: "k".into(),
        }];
        assert_ne!(
            remove_member_message(1, "m", 1, &keys),
            remove_member_message(1, "m", 2, &keys)
        );
    }

    #[test]
    fn leaves_roundtrip() {
        let c = "12345678901234567890123456789";
        assert_eq!(leaf_to_decimal(&commitment_to_leaf(c).unwrap()), c);
        assert!(commitment_to_leaf("not-a-number").is_none());
        assert!(commitment_to_leaf("-1").is_none());
        assert!(commitment_to_leaf("").is_none());
        // 2^256 doesn't fit in 32 bytes.
        let too_big: BigUint = BigUint::from(1u8) << 256u32;
        assert!(commitment_to_leaf(&too_big.to_string()).is_none());
    }

    #[test]
    fn file_names() {
        assert!(is_valid_file_name("notes v2.txt"));
        assert!(!is_valid_file_name("../etc/passwd"));
        assert!(!is_valid_file_name("a/b"));
        assert!(!is_valid_file_name(".."));
        assert!(!is_valid_file_name("."));
        // Windows device names and names Windows would silently change.
        assert!(!is_valid_file_name("CON"));
        assert!(!is_valid_file_name("nul.txt"));
        assert!(!is_valid_file_name("com1.log"));
        assert!(is_valid_file_name("computer.txt"));
        assert!(!is_valid_file_name("a."));
        assert!(!is_valid_file_name(" a"));
        assert!(!is_valid_file_name("a "));
    }

    #[test]
    fn tree_depths() {
        assert_eq!(tree_depth(1), 1);
        assert_eq!(tree_depth(2), 1);
        assert_eq!(tree_depth(3), 2);
        assert_eq!(tree_depth(4), 2);
        assert_eq!(tree_depth(5), 3);
        assert_eq!(tree_depth(1024), 10);
    }

    #[test]
    fn write_tokens_hash_deterministically() {
        assert_eq!(write_token_hash("t"), write_token_hash("t"));
        assert_ne!(write_token_hash("t"), write_token_hash("u"));
        assert_eq!(write_token_hash("t").len(), 64);
    }
}
