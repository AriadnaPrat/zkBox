use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use common::{AddMemberRequest, CreateGroupRequest, GroupInfo};
use serde::Deserialize;

use crate::api::{ApiError, AppState};
use crate::database::{Database, GroupRow};
use crate::group::{self, GroupError, commitment_to_element};
use crate::proof;

pub async fn group_info(db: &mut Database, row: GroupRow) -> Result<GroupInfo, GroupError> {
    let members = db.get_members(row.id).await?;
    Ok(GroupInfo {
        id: row.id,
        name: row.name,
        merkle_root: row.merkle_root,
        owner_commitment: row.owner_commitment,
        members,
    })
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
        return Err(GroupError::Semaphore("group name must be 1-64 characters".into()).into());
    }
    commitment_to_element(&req.owner_commitment)?;
    // Verify without holding the DB lock (it takes a while), then burn the nullifier.
    let nullifier =
        proof::verify_only(&req.proof, &req.owner_commitment, &common::create_group_message(name)).await?;

    let mut db = state.db.lock().await;
    if !db.use_nullifier(&nullifier).await? {
        return Err(GroupError::ProofReused.into());
    }
    let id = group::create_group(&mut db, name, &req.owner_commitment).await?;
    let row = db.get_group(id).await?.ok_or(GroupError::NotFound(id))?;
    Ok((StatusCode::CREATED, Json(group_info(&mut db, row).await?)))
}

#[derive(Deserialize)]
pub struct ListQuery {
    /// Groups owned by this commitment.
    owner: Option<String>,
    /// Groups this commitment is a member of.
    member: Option<String>,
}

/// `GET /groups?owner=<c>` or `GET /groups?member=<c>`
pub async fn list_groups(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<GroupInfo>>, ApiError> {
    let mut db = state.db.lock().await;
    let rows = match (q.owner, q.member) {
        (Some(owner), None) => db.get_my_groups(&owner).await?,
        (None, Some(member)) => db.get_groups_with_member(&member).await?,
        _ => {
            return Err(GroupError::InvalidCommitment("use ?owner=<c> or ?member=<c>".into()).into());
        }
    };
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(group_info(&mut db, row).await?);
    }
    Ok(Json(groups))
}

/// `GET /groups/{id}`
pub async fn get_group(
    State(state): State<AppState>,
    Path(id): Path<i32>,
) -> Result<Json<GroupInfo>, ApiError> {
    let mut db = state.db.lock().await;
    let row = db.get_group(id).await?.ok_or(GroupError::NotFound(id))?;
    Ok(Json(group_info(&mut db, row).await?))
}

/// `POST /groups/{id}/members`: only the owner (proved with a one-leaf proof)
/// can add members.
pub async fn add_member(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<GroupInfo>, ApiError> {
    commitment_to_element(&req.commitment)?;
    let owner = {
        let mut db = state.db.lock().await;
        db.get_group(id).await?.ok_or(GroupError::NotFound(id))?.owner_commitment
    };

    let message = common::add_member_message(id, &req.commitment);
    let nullifier = proof::verify_only(&req.proof, &owner, &message).await?;

    let mut db = state.db.lock().await;
    if !db.use_nullifier(&nullifier).await? {
        return Err(GroupError::ProofReused.into());
    }
    db.insert_identity(&req.commitment).await?;
    group::add_member(&mut db, id, &owner, &req.commitment).await?;
    let row = db.get_group(id).await?.ok_or(GroupError::NotFound(id))?;
    Ok(Json(group_info(&mut db, row).await?))
}
