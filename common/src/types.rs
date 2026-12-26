//! Requests and responses of the API, and the rules for file names.

use serde::{Deserialize, Serialize};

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
