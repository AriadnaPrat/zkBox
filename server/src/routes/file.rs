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
use crate::database::GroupRow;
use crate::error::AppError;
use crate::proof;

/// The group with its current Merkle root: membership proofs must be made against it.
async fn group_with_root(state: &AppState, group_id: i32) -> Result<(GroupRow, String), AppError> {
    let group = state
        .db
        .get_group(group_id)
        .await?
        .ok_or(AppError::NotFound(group_id))?;
    let root = group
        .merkle_root
        .clone()
        .ok_or_else(|| AppError::BadRequest("group has no members".into()))?;
    Ok((group, root))
}

fn check_name(name: &str) -> Result<(), AppError> {
    if common::is_valid_file_name(name) {
        Ok(())
    } else {
        Err(AppError::InvalidFileName(name.to_string()))
    }
}

/// `POST /groups/{id}/files/list`: the files of a group.
/// Needs a membership proof, so only members can see them.
pub async fn list_files(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<ListFilesRequest>,
) -> Result<Json<Vec<FileEntry>>, AppError> {
    let (_, root) = group_with_root(&state, id).await?;
    proof::verify_and_burn(
        &state.db,
        &req.proof,
        &root,
        &common::list_files_message(id),
    )
    .await?;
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
) -> Result<StatusCode, AppError> {
    check_name(&req.name)?;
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

    let (group, root) = group_with_root(&state, id).await?;
    if req.key_epoch != group.key_epoch {
        // Encrypted with an old key (the client hasn't seen a member removal).
        return Err(AppError::Conflict);
    }
    let used = state.db.group_usage(id, &req.name).await?;
    if used + content.len() as i64 > limits.max_group_bytes {
        return Err(AppError::TooLarge(format!(
            "the group is over its quota of {} bytes",
            limits.max_group_bytes
        )));
    }

    let message = common::upload_message(id, &req.name, req.key_epoch, &content);
    proof::verify_and_burn(&state.db, &req.proof, &root, &message).await?;

    state.files.save(id, &req.name, &content).await?;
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
) -> Result<Json<FileContent>, AppError> {
    check_name(&req.name)?;
    let (_, root) = group_with_root(&state, id).await?;
    let message = common::download_message(id, &req.name);
    proof::verify_and_burn(&state.db, &req.proof, &root, &message).await?;

    let file = state
        .db
        .get_file(id, &req.name)
        .await?
        .ok_or_else(|| AppError::FileNotFound(req.name.clone()))?;
    let content = state.files.load(id, &req.name).await?;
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
) -> Result<StatusCode, AppError> {
    check_name(&req.name)?;
    let (_, root) = group_with_root(&state, id).await?;
    let message = common::delete_file_message(id, &req.name);
    proof::verify_and_burn(&state.db, &req.proof, &root, &message).await?;

    if !state.db.delete_file(id, &req.name).await? {
        return Err(AppError::FileNotFound(req.name));
    }
    state.files.remove(id, &req.name).await?;
    Ok(StatusCode::NO_CONTENT)
}
