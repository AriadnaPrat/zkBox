//! Tipos compartidos entre `cli` y `server`.
//!
//! Todo lo que viaja entre cliente y servidor (grupos, compromisos,
//! pruebas...) debe definirse aquí una sola vez.

/// Compromiso público de una identidad Semaphore (32 bytes).
pub type Commitment = [u8; 32];

use serde::{Deserialize, Serialize};

/// `POST /identity`: registra el compromiso público de una identidad.
/// El compromiso va en decimal, igual que lo representa Semaphore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterIdentityRequest {
    pub commitment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterIdentityResponse {
    pub commitment: String,
}

/// Cuerpo de cualquier respuesta de error de la API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}
