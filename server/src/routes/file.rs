use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::{
    DeleteFileRequest, DownloadFileRequest, FileContent, FileEntry, ListFilesRequest,
    UploadFileRequest,
};

use crate::api::AppState;
use crate::database::{FileRow, GroupRow, NewFile};
use crate::error::AppError;
use crate::proof;

impl From<FileRow> for FileEntry {
    fn from(f: FileRow) -> Self {
        FileEntry {
            name: f.name,
            size: f.size,
            key_epoch: f.key_epoch,
            version: f.version,
        }
    }
}

/// A group's current tree: membership proofs must be made against this root,
/// for a tree of this depth.
struct Tree {
    group: GroupRow,
    root: String,
    depth: u16,
}

async fn tree_of(state: &AppState, group_id: i32) -> Result<Tree, AppError> {
    let group = state
        .db
        .get_group(group_id)
        .await?
        .ok_or(AppError::NotFound(group_id))?;
    let root = group
        .merkle_root
        .clone()
        .ok_or_else(|| AppError::BadRequest("group has no members".into()))?;
    let depth = common::tree_depth(state.db.member_count(group_id).await?);
    Ok(Tree { group, root, depth })
}

/// Checks a membership proof for `message`.
async fn member_proof(
    state: &AppState,
    tree: &Tree,
    proof: &str,
    message: &str,
) -> Result<(), AppError> {
    proof::verify_and_burn(&state.db, proof, &tree.root, tree.depth, message).await
}

fn check_name(name: &str) -> Result<(), AppError> {
    if common::is_valid_file_name(name) {
        Ok(())
    } else {
        Err(AppError::InvalidFileName(name.to_string()))
    }
}

fn check_token_hash(hash: &str) -> Result<(), AppError> {
    if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(AppError::BadRequest("bad write token hash".into()))
    }
}

/// `POST /groups/{id}/files/list`: the files of a group.
/// Needs a membership proof, so only members can see them.
pub async fn list_files(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<ListFilesRequest>,
) -> Result<Json<Vec<FileEntry>>, AppError> {
    let tree = tree_of(&state, id).await?;
    member_proof(&state, &tree, &req.proof, &common::list_files_message(id)).await?;
    let files = state
        .db
        .get_files_per_group(id)
        .await?
        .into_iter()
        .map(FileEntry::from)
        .collect();
    Ok(Json(files))
}

/// `POST /groups/{id}/files`: a member uploads a new file, or replaces one
/// they uploaded (with its write token). The proof shows membership without
/// revealing which member.
pub async fn upload_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<UploadFileRequest>,
) -> Result<StatusCode, AppError> {
    check_name(&req.name)?;
    check_token_hash(&req.write_token_hash)?;
    let content = BASE64
        .decode(&req.content)
        .map_err(|_| AppError::BadRequest("content is not valid base64".into()))?;
    let limits = state.limits;
    if content.len() > limits.max_file_bytes {
        return Err(AppError::TooLarge(format!(
            "files can be at most {} bytes",
            limits.max_file_bytes
        )));
    }

    let tree = tree_of(&state, id).await?;
    if req.key_epoch != tree.group.key_epoch {
        // Encrypted with an old key (the client hasn't seen a member removal).
        return Err(AppError::Conflict);
    }
    // Cheap early answer; the real check is in `put_file`, under a lock.
    if state.db.group_usage(id).await? + content.len() as i64 > limits.max_group_bytes {
        return Err(AppError::TooLarge(
            "the group is over its storage quota".into(),
        ));
    }

    let message = common::upload_message(
        id,
        &req.name,
        req.key_epoch,
        req.version,
        &req.write_token_hash,
        &content,
    );
    member_proof(&state, &tree, &req.proof, &message).await?;

    let staged = state.files.stage(id, &req.name, &content).await?;
    let file = NewFile {
        name: &req.name,
        size: content.len() as i64,
        key_epoch: req.key_epoch,
        version: req.version,
        write_token_hash: &req.write_token_hash,
        write_token: req.write_token.as_deref(),
    };
    let result = state
        .db
        .put_file(id, &file, limits.max_group_bytes, || {
            state.files.commit(&staged, id, &req.name)
        })
        .await;
    if result.is_err() {
        state.files.discard(&staged).await;
    }
    result?;
    Ok(StatusCode::CREATED)
}

/// `POST /groups/{id}/files/download`: a member downloads a file.
pub async fn download_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<DownloadFileRequest>,
) -> Result<Json<FileContent>, AppError> {
    check_name(&req.name)?;
    let tree = tree_of(&state, id).await?;
    let message = common::download_message(id, &req.name);
    member_proof(&state, &tree, &req.proof, &message).await?;

    let file = state
        .db
        .get_file(id, &req.name)
        .await?
        .ok_or_else(|| AppError::FileNotFound(req.name.clone()))?;
    let content = state.files.load(id, &req.name).await?;
    Ok(Json(FileContent {
        name: req.name,
        key_epoch: file.key_epoch,
        version: file.version,
        content: BASE64.encode(content),
    }))
}

/// `POST /groups/{id}/files/delete`: deletes a file. Either its uploader
/// (member proof + write token) or the group owner (owner identity proof).
pub async fn delete_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<DeleteFileRequest>,
) -> Result<StatusCode, AppError> {
    check_name(&req.name)?;
    let tree = tree_of(&state, id).await?;
    let message = common::delete_file_message(id, &req.name);
    match &req.write_token {
        Some(_) => member_proof(&state, &tree, &req.proof, &message).await?,
        None => {
            let owner = &tree.group.owner_commitment;
            proof::verify_and_burn(&state.db, &req.proof, owner, 1, &message).await?
        }
    }

    if !state
        .db
        .delete_file(id, &req.name, req.write_token.as_deref())
        .await?
    {
        return Err(AppError::FileNotFound(req.name));
    }
    state.files.remove(id, &req.name).await?;
    Ok(StatusCode::NO_CONTENT)
}
