//! The message bound to each proof, and the write tokens of files.
//!
//! A Semaphore proof carries a `message` and a `scope` of at most 32 bytes.
//! To bind each proof to a single action, the `message` is a digest (hash)
//! of that action. So a proof made to upload `a.txt` can't be used to upload
//! another file or for any other operation. Client and server compute the message
//! with these same functions.

use sha2::{Digest, Sha256};

use crate::types::{MemberKey, PublicKey, WrappedKey};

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

/// Message proving a member wants to download this file.
pub fn download_message(group_id: i32, file_name: &str) -> String {
    digest32(format!("zkbox:get:{group_id}:{file_name}").as_bytes())
}

/// Message proving a member wants to delete this file.
pub fn delete_file_message(group_id: i32, file_name: &str) -> String {
    digest32(format!("zkbox:delete:{group_id}:{file_name}").as_bytes())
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
