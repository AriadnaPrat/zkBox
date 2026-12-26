use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::{DownloadFileRequest, FileContent, ListFilesRequest, UploadFileRequest};

use crate::api::{ApiError, AppState};
use crate::files;
use crate::group::GroupError;
use crate::proof;

/// Current Merkle root of a group: membership proofs must be made against it.
async fn current_root(state: &AppState, group_id: i32) -> Result<String, GroupError> {
    let mut db = state.db.lock().await;
    let group = db
        .get_group(group_id)
        .await?
        .ok_or(GroupError::NotFound(group_id))?;
    group
        .merkle_root
        .ok_or_else(|| GroupError::BadRequest("group has no members".into()))
}

async fn burn(state: &AppState, nullifier: &str) -> Result<(), GroupError> {
    if state.db.lock().await.use_nullifier(nullifier).await? {
        Ok(())
    } else {
        Err(GroupError::ProofReused)
    }
}

/// `POST /groups/{id}/files/list`: names of the files in a group.
/// Needs a membership proof, so only members can see them.
pub async fn list_files(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<ListFilesRequest>,
) -> Result<Json<Vec<String>>, ApiError> {
    let root = current_root(&state, id).await?;
    let nullifier = proof::verify_only(&req.proof, &root, &common::list_files_message(id)).await?;
    burn(&state, &nullifier).await?;
    Ok(Json(state.db.lock().await.get_files_per_group(id).await?))
}

/// `POST /groups/{id}/files`: a member uploads (or overwrites) a file.
/// The proof shows membership without revealing which member.
pub async fn upload_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<UploadFileRequest>,
) -> Result<StatusCode, ApiError> {
    if !common::is_valid_file_name(&req.name) {
        return Err(GroupError::InvalidFileName(req.name).into());
    }
    let content = BASE64
        .decode(&req.content)
        .map_err(|_| GroupError::BadRequest("content is not valid base64".into()))?;

    let root = current_root(&state, id).await?;
    let message = common::upload_message(id, &req.name, &content);
    let nullifier = proof::verify_only(&req.proof, &root, &message).await?;
    burn(&state, &nullifier).await?;

    files::save(id, &req.name, &content).await?;
    state.db.lock().await.insert_file(&req.name, id).await?;
    Ok(StatusCode::CREATED)
}

/// `POST /groups/{id}/files/download`: a member downloads a file.
pub async fn download_file(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<DownloadFileRequest>,
) -> Result<Json<FileContent>, ApiError> {
    if !common::is_valid_file_name(&req.name) {
        return Err(GroupError::InvalidFileName(req.name).into());
    }
    let root = current_root(&state, id).await?;
    let message = common::download_message(id, &req.name);
    let nullifier = proof::verify_only(&req.proof, &root, &message).await?;
    burn(&state, &nullifier).await?;

    let content = files::load(id, &req.name).await?;
    Ok(Json(FileContent {
        name: req.name,
        content: BASE64.encode(content),
    }))
}
