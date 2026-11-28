//! Axum + utoipa `OpenAPI` 3.1 HTTP/SSE/WebSocket backend API.
//!
//! Full implementation lands in Phase 4.

use hpm_runtime as _;

/// Canonical `OpenAPI` schema version served by `hpm-api`.
pub const API_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
