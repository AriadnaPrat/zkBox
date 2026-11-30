//! Types shared between `cli` and `server`.
//!
//! Everything that travels between client and server (groups, commitments,
//! proofs...) should be defined here, exactly once.
//!
//! Commitments and Merkle roots always travel as decimal numbers,
//! the same way Semaphore represents them.
//!
//! Semaphore proofs travel as the JSON produced by
//! `SemaphoreProof::export()`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

/// Message proving the owner wants to create a group with this name.
pub fn create_group_message(name: &str) -> String {
    digest32(format!("zkbox:create-group:{name}").as_bytes())
}

/// Message proving the group owner wants to add `member`.
pub fn add_member_message(group_id: i32, member: &str) -> String {
    digest32(format!("zkbox:add-member:{group_id}:{member}").as_bytes())
}

/// Message proving a member wants to upload this file with this content.
pub fn upload_message(group_id: i32, file_name: &str, content: &[u8]) -> String {
    let content_hash = hex::encode(Sha256::digest(content));
    digest32(format!("zkbox:put:{group_id}:{file_name}:{content_hash}").as_bytes())
}

/// Message proving a member wants to download this file.
pub fn download_message(group_id: i32, file_name: &str) -> String {
    digest32(format!("zkbox:get:{group_id}:{file_name}").as_bytes())
}

/// Checks that a file name is safe to store on disk
/// (no paths, no `..`, no unusual characters).
pub fn is_valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
}

// ---------------------------------------------------------------------------
// API requests and responses
// ---------------------------------------------------------------------------

/// `POST /identity`: registers the public commitment of an identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterIdentityRequest {
    pub commitment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterIdentityResponse {
    pub commitment: String,
}

/// `POST /groups`: creates a group. The proof shows that the sender
/// owns `owner_commitment` (one-leaf tree).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub owner_commitment: String,
    pub proof: String,
}

/// `POST /groups/{id}/members`: the owner adds a member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddMemberRequest {
    pub commitment: String,
    pub proof: String,
}

/// Public information about a group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupInfo {
    pub id: i32,
    pub name: String,
    pub merkle_root: Option<String>,
    pub owner_commitment: String,
    /// Member commitments, in tree leaf order.
    pub members: Vec<String>,
}

/// `POST /groups/{id}/files`: a member uploads a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadFileRequest {
    pub name: String,
    /// Base64-encoded content.
    pub content: String,
    pub proof: String,
}

/// `POST /groups/{id}/files/download`: a member downloads a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadFileRequest {
    pub name: String,
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileContent {
    pub name: String,
    /// Base64-encoded content.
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

    #[test]
    fn messages_fit_in_a_proof() {
        assert_eq!(create_group_message("g").len(), 32);
        assert_ne!(download_message(1, "a"), download_message(2, "a"));
    }

    #[test]
    fn file_names() {
        assert!(is_valid_file_name("notes v2.txt"));
        assert!(!is_valid_file_name("../etc/passwd"));
        assert!(!is_valid_file_name("a/b"));
        assert!(!is_valid_file_name(".."));
    }
}
