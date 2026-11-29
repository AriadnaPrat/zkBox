//! Tipos compartidos entre `cli` y `server`.
//!
//! Todo lo que viaja entre cliente y servidor (grupos, compromisos,
//! pruebas...) debe definirse aquí una sola vez.

/// Compromiso público de una identidad Semaphore (32 bytes).
pub type Commitment = [u8; 32];
