use axum::{Json, extract::State, http::StatusCode};
use common::{RegisterIdentityRequest, RegisterIdentityResponse};

use crate::api::{ApiError, AppState};
use crate::group::commitment_to_element;

/// `POST /identity`: registers an identity commitment. Idempotent.
pub async fn register_identity(
    State(state): State<AppState>,
    Json(req): Json<RegisterIdentityRequest>,
) -> Result<(StatusCode, Json<RegisterIdentityResponse>), ApiError> {
    // Reject anything that is not a valid tree leaf before touching the DB.
    commitment_to_element(&req.commitment)?;

    state.db.lock().await.insert_identity(&req.commitment).await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterIdentityResponse { commitment: req.commitment }),
    ))
}
