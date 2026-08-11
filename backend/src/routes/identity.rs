use axum::{Json};
use serde::{Deserialize, Serialize};
use crate::database::Database;

#[derive(Deserialize)]
struct CommitmentRequest {
    commitment: String,
}

#[derive(Serialize)]
struct CommitmentResponse {
    commitment: String,
}

async fn set_commitment(
    Json(req): Json<CommitmentRequest>,
) -> Json<CommitmentResponse> {

    Json(CommitmentResponse {
        commitment: format!("commitment de {}", req.user),
    })
}