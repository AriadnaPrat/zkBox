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

use crate::api::{ApiError, AppState};
use crate::database::GroupRow;
use crate::files;
use crate::group::GroupError;
use crate::proof;

/// The group with its current Merkle root: membership proofs must be made against it.
async fn group_with_root(
    state: &AppState,
    group_id: i32,
) -> Result<(GroupRow, String), GroupError> {
    let group = state
        .db
        .get_group(group_id)
        .await?
        .ok_or(GroupError::NotFound(group_id))?;
    let root = group
        .merkle_root
        .clone()
        .ok_or_else(|| GroupError::BadRequest("group has no members".into()))?;
    Ok((group, root))
}

async fn burn(state: &AppState, nullifier: &str) -> Result<(), GroupError> {
    if state.db.use_nullifier(nullifier).await? {
        Ok(())
    } else {
        Err(GroupError::ProofReused)
    }
}

fn check_name(name: &str) -> Result<(), GroupError> {
    if common::is_valid_file_name(name) {
        Ok(())
    } else {
        Err(GroupError::InvalidFileName(name.to_string()))
    }
}

/// `POST /groups/{id}/files/list`: the files of a group.
/// Needs a membership proof, so only members can see them.
pub async fn list_files(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<ListFilesRequest>,
) -> Result<Json<Vec<FileEntry>>, ApiError> {
    let (_, root) = group_with_root(&state, id).await?;
    let nullifier = proof::verify_only(&req.proof, &root, &common::list_files_message(id)).await?;
    burn(&state, &nullifier).await?;
    let files = state
        .db
        .get_files_per_group(id)
        .await?
        .into_iter()
        .map(|f| FileEntry {
            name: f.name,
            size: f.size,
            key_epoch: f.key_epoch,
        })
        .collect();
    Ok(Json(files))
}

/// `POST /groups/{id}/files`: a member uploads (or overwrites) a file.
/// The proof shows membership without revealing which member.
pub async fn upload_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<UploadFileRequest>,
) -> Result<StatusCode, ApiError> {
    check_name(&req.name)?;
    let content = BASE64
        .decode(&req.content)
        .map_err(|_| GroupError::BadRequest("content is not valid base64".into()))?;
    let limits = state.limits;
    if content.len() > limits.max_file_bytes {
        return Err(GroupError::TooLarge(format!(
            "files can be at most {} bytes",
            limits.max_file_bytes
        ))
        .into());
    }

    let (group, root) = group_with_root(&state, id).await?;
    if req.key_epoch != group.key_epoch {
        // Encrypted with an old key (the client hasn't seen a member removal).
        return Err(GroupError::Conflict.into());
    }
    let used = state.db.group_usage(id, &req.name).await?;
    if used + content.len() as i64 > limits.max_group_bytes {
        return Err(GroupError::TooLarge(format!(
            "the group is over its quota of {} bytes",
            limits.max_group_bytes
        ))
        .into());
    }

    let message = common::upload_message(id, &req.name, req.key_epoch, &content);
    let nullifier = proof::verify_only(&req.proof, &root, &message).await?;
    burn(&state, &nullifier).await?;

    files::save(id, &req.name, &content).await?;
    state
        .db
        .insert_file(&req.name, id, content.len() as i64, req.key_epoch)
        .await?;
    Ok(StatusCode::CREATED)
}

/// `POST /groups/{id}/files/download`: a member downloads a file.
pub async fn download_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<DownloadFileRequest>,
) -> Result<Json<FileContent>, ApiError> {
    check_name(&req.name)?;
    let (_, root) = group_with_root(&state, id).await?;
    let message = common::download_message(id, &req.name);
    let nullifier = proof::verify_only(&req.proof, &root, &message).await?;
    burn(&state, &nullifier).await?;

    let file = state
        .db
        .get_file(id, &req.name)
        .await?
        .ok_or_else(|| GroupError::FileNotFound(req.name.clone()))?;
    let content = files::load(id, &req.name).await?;
    Ok(Json(FileContent {
        name: req.name,
        key_epoch: file.key_epoch,
        content: BASE64.encode(content),
    }))
}

/// `POST /groups/{id}/files/delete`: any member can delete a file.
pub async fn delete_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<DeleteFileRequest>,
) -> Result<StatusCode, ApiError> {
    check_name(&req.name)?;
    let (_, root) = group_with_root(&state, id).await?;
    let message = common::delete_file_message(id, &req.name);
    let nullifier = proof::verify_only(&req.proof, &root, &message).await?;
    burn(&state, &nullifier).await?;

    if !state.db.delete_file(id, &req.name).await? {
        return Err(GroupError::FileNotFound(req.name).into());
    }
    files::remove(id, &req.name).await?;
    Ok(StatusCode::NO_CONTENT)
}
