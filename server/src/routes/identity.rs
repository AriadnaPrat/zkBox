use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use common::{IdentityInfo, PublicKey, RegisterIdentityRequest};

use crate::api::{ApiError, AppState};
use crate::group::{GroupError, commitment_to_element};
use crate::proof;

/// Public keys are coordinates of a Baby Jubjub point: decimal, < 2^254.
fn check_coordinate(c: &str) -> Result<(), GroupError> {
    if c.is_empty() || c.len() > 80 || !c.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GroupError::BadRequest(format!(
            "bad public key coordinate: {c}"
        )));
    }
    Ok(())
}

/// `POST /identity`: registers an identity and its public key.
/// The one-leaf proof shows the caller holds the identity, so nobody can
/// publish a wrong key for someone else's commitment. Idempotent.
pub async fn register_identity(
    State(state): State<AppState>,
    Json(req): Json<RegisterIdentityRequest>,
) -> Result<(StatusCode, Json<IdentityInfo>), ApiError> {
    // Reject anything that is not a valid tree leaf before touching the DB.
    commitment_to_element(&req.commitment)?;
    check_coordinate(&req.public_key.x)?;
    check_coordinate(&req.public_key.y)?;

    let message = common::register_identity_message(&req.commitment, &req.public_key);
    let nullifier = proof::verify_only(&req.proof, &req.commitment, &message).await?;

    let mut db = state.db.lock().await;
    if !db.use_nullifier(&nullifier).await? {
        return Err(GroupError::ProofReused.into());
    }
    db.set_public_key(&req.commitment, &req.public_key.x, &req.public_key.y)
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(IdentityInfo {
            commitment: req.commitment,
            public_key: Some(req.public_key),
        }),
    ))
}

/// `GET /identity/{commitment}`: an identity's public key. Public, like the
/// commitment itself; clients check that it hashes to the commitment.
pub async fn get_identity(
    State(state): State<AppState>,
    Path(commitment): Path<String>,
) -> Result<Json<IdentityInfo>, ApiError> {
    commitment_to_element(&commitment)?;
    let key = state
        .db
        .lock()
        .await
        .get_public_key(&commitment)
        .await?
        .ok_or_else(|| GroupError::UnknownIdentity(commitment.clone()))?;
    Ok(Json(IdentityInfo {
        commitment,
        public_key: key.map(|(x, y)| PublicKey { x, y }),
    }))
}
