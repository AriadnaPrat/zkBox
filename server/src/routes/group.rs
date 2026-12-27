use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use common::{
    AddMemberRequest, CreateGroupRequest, GroupInfo, QueryGroupsRequest, RemoveMemberRequest,
    WrappedKey,
};

use crate::api::AppState;
use crate::database::{Database, GroupRow};
use crate::error::AppError;
use crate::group::{self, commitment_to_element};
use crate::proof;

/// Wrapped keys are opaque hex blobs (nonce + ciphertext of a 32-byte key).
fn check_wrapped_key(k: &str) -> Result<(), AppError> {
    if k.is_empty() || k.len() > 256 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest("bad wrapped key".into()));
    }
    Ok(())
}

/// The group as seen by `viewer` (members plus the viewer's wrapped keys).
async fn group_info(db: &Database, row: GroupRow, viewer: &str) -> Result<GroupInfo, AppError> {
    let members = db.get_members(row.id).await?;
    let my_wrapped_keys = db
        .get_wrapped_keys(row.id, viewer)
        .await?
        .into_iter()
        .map(|(epoch, key)| WrappedKey { epoch, key })
        .collect();
    Ok(GroupInfo {
        id: row.id,
        name: row.name,
        merkle_root: row.merkle_root,
        owner_commitment: row.owner_commitment,
        members,
        key_epoch: row.key_epoch,
        my_wrapped_keys,
    })
}

async fn owner_of(db: &Database, id: i32) -> Result<GroupRow, AppError> {
    db.get_group(id).await?.ok_or(AppError::NotFound(id))
}

/// The group as it is now, seen by `viewer`.
async fn reload(db: &Database, id: i32, viewer: &str) -> Result<Json<GroupInfo>, AppError> {
    let row = owner_of(db, id).await?;
    Ok(Json(group_info(db, row, viewer).await?))
}

/// `POST /groups`: creates a group. The proof must be made over a one-leaf
/// tree containing the owner's commitment (its root is the commitment itself),
/// which proves the caller holds that identity.
pub async fn create_group(
    State(state): State<AppState>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupInfo>), AppError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(AppError::BadRequest(
            "group name must be 1-64 characters".into(),
        ));
    }
    commitment_to_element(&req.owner_commitment)?;
    check_wrapped_key(&req.wrapped_key)?;

    let message = common::create_group_message(name, &req.wrapped_key);
    proof::verify_and_burn(&state.db, &req.proof, &req.owner_commitment, 1, &message).await?;

    let db = &state.db;
    let id = group::create_group(db, name, &req.owner_commitment, Some(&req.wrapped_key)).await?;
    Ok((
        StatusCode::CREATED,
        reload(db, id, &req.owner_commitment).await?,
    ))
}

/// `POST /groups/query`: the groups the caller is a member of (owned ones
/// included). Only the holder of the commitment can ask, so nobody else can
/// find out which groups an identity is in.
pub async fn query_groups(
    State(state): State<AppState>,
    Json(req): Json<QueryGroupsRequest>,
) -> Result<Json<Vec<GroupInfo>>, AppError> {
    commitment_to_element(&req.commitment)?;
    let message = common::query_groups_message(&req.commitment);
    proof::verify_and_burn(&state.db, &req.proof, &req.commitment, 1, &message).await?;

    let db = &state.db;
    let rows = db.get_groups_with_member(&req.commitment).await?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(group_info(db, row, &req.commitment).await?);
    }
    Ok(Json(groups))
}

/// `POST /groups/{id}/members`: only the owner (proved with a one-leaf proof)
/// can add members. The new member gets every group key so far.
pub async fn add_member(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<GroupInfo>, AppError> {
    commitment_to_element(&req.commitment)?;
    let db = &state.db;
    let group = owner_of(db, id).await?;

    // One key per epoch, 0..=key_epoch, in order.
    let epochs_ok = req.wrapped_keys.len() == group.key_epoch as usize + 1
        && req
            .wrapped_keys
            .iter()
            .enumerate()
            .all(|(i, k)| k.epoch == i as i32);
    if !epochs_ok {
        // The group moved to another epoch since the client looked at it.
        return Err(AppError::Conflict);
    }
    for k in &req.wrapped_keys {
        check_wrapped_key(&k.key)?;
    }

    let message = common::add_member_message(id, &req.commitment, &req.wrapped_keys);
    proof::verify_and_burn(db, &req.proof, &group.owner_commitment, 1, &message).await?;

    db.insert_identity(&req.commitment).await?;
    let keys: Vec<_> = req
        .wrapped_keys
        .into_iter()
        .map(|k| (k.epoch, k.key))
        .collect();
    group::add_member(db, id, &group.owner_commitment, &req.commitment, &keys).await?;
    reload(db, id, &group.owner_commitment).await
}

/// `POST /groups/{id}/members/remove`: the owner removes a member and
/// rotates the group key. The removed member is no longer a leaf of the tree,
/// so their membership proofs stop working, and files uploaded from now on
/// use a key they never get.
pub async fn remove_member(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<RemoveMemberRequest>,
) -> Result<Json<GroupInfo>, AppError> {
    commitment_to_element(&req.commitment)?;
    for k in &req.wrapped_keys {
        commitment_to_element(&k.member)?;
        check_wrapped_key(&k.key)?;
    }
    let db = &state.db;
    let group = owner_of(db, id).await?;

    let message =
        common::remove_member_message(id, &req.commitment, req.new_epoch, &req.wrapped_keys);
    proof::verify_and_burn(db, &req.proof, &group.owner_commitment, 1, &message).await?;

    let keys: Vec<_> = req
        .wrapped_keys
        .into_iter()
        .map(|k| (k.member, k.key))
        .collect();
    group::remove_member(
        db,
        id,
        &group.owner_commitment,
        &req.commitment,
        req.new_epoch,
        &keys,
    )
    .await?;
    reload(db, id, &group.owner_commitment).await
}
