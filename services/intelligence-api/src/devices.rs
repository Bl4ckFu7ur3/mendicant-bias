//! Device administration: revocation.
//!
//! Revocation is the one operator action that must work quickly and completely.
//! After it takes effect the device's **next** request is refused, because identity
//! is re-resolved from the database on every request. There is no connection
//! registry, so a request already in flight finishes within the 30-second request
//! timeout - that is the documented residual window, not an oversight.
//!
//! What revocation does **not** do:
//!
//! * it does not revoke the certificate at the CA. The certificate stays valid for
//!   TLS; the service simply stops resolving it to a device. CRL/OCSP is not
//!   implemented and is not claimed.
//! * it does not delete anything. Consent rows, reports and audit events stay, so
//!   what the device did remains reviewable. Deleting them would make an incident
//!   untraceable.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::http::{AdminIdentity, AppState, Problem};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    /// Why the device is revoked. Recorded in the audit trail - a revocation without
    /// a stated reason is a fact nobody can review later.
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct Revoked {
    pub device_id: Uuid,
    pub status: String,
    /// True when the device was already revoked; the call is idempotent and says so
    /// instead of pretending it changed something.
    pub already_revoked: bool,
}

/// `POST /v1/admin/devices/{device_id}/revoke`
pub async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path(device_id): Path<Uuid>,
    Json(request): Json<RevokeRequest>,
) -> Response {
    if !admin.may_enroll() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not revoke devices.")
            .into_response();
    }

    let reason = request.reason.trim();
    if reason.is_empty() || reason.chars().count() > 256 {
        return Problem::bad_request("reason must be between 1 and 256 characters").into_response();
    }

    match state
        .database
        .revoke_device(admin.tenant_id, device_id, &admin.actor(), reason)
        .await
    {
        // a device of another tenant is a 404, not a 403: the caller does not get to
        // learn that it exists
        Ok(None) => Problem::not_found().into_response(),
        Ok(Some(already_revoked)) => (
            StatusCode::OK,
            Json(Revoked {
                device_id,
                status: "revoked".to_string(),
                already_revoked,
            }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
