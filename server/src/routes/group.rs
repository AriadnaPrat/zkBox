use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use common::{AddMemberRequest, CreateGroupRequest, GroupInfo, QueryGroupsRequest};

use crate::api::{ApiError, AppState};
use crate::database::{Database, GroupRow};
use crate::group::{self, GroupError, commitment_to_element};
use crate::proof;

/// Wrapped keys are opaque hex blobs (nonce + ciphertext of a 32-byte key).
fn check_wrapped_key(k: &str) -> Result<(), GroupError> {
    if k.is_empty() || k.len() > 256 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GroupError::BadRequest("bad wrapped key".into()));
    }
    Ok(())
}

/// The group as seen by `viewer` (members plus the viewer's wrapped key).
async fn group_info(
    db: &mut Database,
    row: GroupRow,
    viewer: &str,
) -> Result<GroupInfo, GroupError> {
    let members = db.get_members(row.id).await?;
    let my_wrapped_key = db.get_wrapped_key(row.id, viewer).await?;
    Ok(GroupInfo {
        id: row.id,
        name: row.name,
        merkle_root: row.merkle_root,
        owner_commitment: row.owner_commitment,
        members,
        my_wrapped_key,
    })
}

async fn burn(db: &mut Database, nullifier: &str) -> Result<(), GroupError> {
    if db.use_nullifier(nullifier).await? {
        Ok(())
    } else {
        Err(GroupError::ProofReused)
    }
}

/// `POST /groups`: creates a group. The proof must be made over a one-leaf
/// tree containing the owner's commitment (its root is the commitment itself),
/// which proves the caller holds that identity.
pub async fn create_group(
    State(state): State<AppState>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupInfo>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(GroupError::BadRequest("group name must be 1-64 characters".into()).into());
    }
    commitment_to_element(&req.owner_commitment)?;
    check_wrapped_key(&req.wrapped_key)?;

    // Verify without holding the DB lock (it takes a while), then burn the nullifier.
    let message = common::create_group_message(name, &req.wrapped_key);
    let nullifier = proof::verify_only(&req.proof, &req.owner_commitment, &message).await?;

    let mut db = state.db.lock().await;
    burn(&mut db, &nullifier).await?;
    let id =
        group::create_group(&mut db, name, &req.owner_commitment, Some(&req.wrapped_key)).await?;
    let row = db.get_group(id).await?.ok_or(GroupError::NotFound(id))?;
    let info = group_info(&mut db, row, &req.owner_commitment).await?;
    Ok((StatusCode::CREATED, Json(info)))
}

/// `POST /groups/query`: the groups the caller is a member of (owned ones
/// included). Only the holder of the commitment can ask, so nobody else can
/// find out which groups an identity is in.
pub async fn query_groups(
    State(state): State<AppState>,
    Json(req): Json<QueryGroupsRequest>,
) -> Result<Json<Vec<GroupInfo>>, ApiError> {
    commitment_to_element(&req.commitment)?;
    let message = common::query_groups_message(&req.commitment);
    let nullifier = proof::verify_only(&req.proof, &req.commitment, &message).await?;

    let mut db = state.db.lock().await;
    burn(&mut db, &nullifier).await?;
    let rows = db.get_groups_with_member(&req.commitment).await?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(group_info(&mut db, row, &req.commitment).await?);
    }
    Ok(Json(groups))
}

/// `POST /groups/{id}/members`: only the owner (proved with a one-leaf proof)
/// can add members.
pub async fn add_member(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<GroupInfo>, ApiError> {
    commitment_to_element(&req.commitment)?;
    check_wrapped_key(&req.wrapped_key)?;
    let owner = {
        let mut db = state.db.lock().await;
        db.get_group(id)
            .await?
            .ok_or(GroupError::NotFound(id))?
            .owner_commitment
    };

    let message = common::add_member_message(id, &req.commitment, &req.wrapped_key);
    let nullifier = proof::verify_only(&req.proof, &owner, &message).await?;

    let mut db = state.db.lock().await;
    burn(&mut db, &nullifier).await?;
    db.insert_identity(&req.commitment).await?;
    group::add_member(&mut db, id, &owner, &req.commitment, Some(&req.wrapped_key)).await?;
    let row = db.get_group(id).await?.ok_or(GroupError::NotFound(id))?;
    Ok(Json(group_info(&mut db, row, &owner).await?))
}
