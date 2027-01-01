//! Consent API.
//!
//! Two sides, two identities:
//!
//! * a **device** reads its own consent state (`GET /v1/devices/me/consents`). Its
//!   identity is the certificate; it can only ever see its own rows.
//! * an **operator** sets consent (`PUT /v1/admin/devices/{id}/consents/{category}`).
//!   The operator is a human holding a registered admin certificate, resolved
//!   through its own table. A device certificate is not an admin certificate.
//!
//! Consent is server-side state, never a request field: the submission side
//! (`incidents`) only compares the version it was given with what is stored here.
//! Every change writes an audit event and an append-only history row.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::db::Database;
use crate::error::Error;
use crate::http::{AdminIdentity, AppState, Problem};
use crate::identity::DeviceIdentity;

/// Categories the contract allows. Duplicated from the schema on purpose: a closed
/// list in code cannot drift silently with a typo in a request.
pub const CATEGORIES: &[&str] = &[
    "security_event",
    "process_metadata",
    "network_metadata",
    "package_inventory",
];

#[derive(Debug, Clone, Serialize)]
pub struct ConsentState {
    pub category: String,
    pub enabled: bool,
    pub version: i32,
    pub set_by: String,
    /// SHA-256 of the consent text this agreement is bound to. Absent only for rows written
    /// before migration 0017.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_digest: Option<String>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl ConsentState {
    pub fn from_row(row: &tokio_postgres::Row) -> Self {
        Self {
            category: row.get("category"),
            enabled: row.get("enabled"),
            version: row.get("version"),
            set_by: row.get("set_by"),
            document_digest: row.try_get("document_digest").ok().flatten(),
            updated_at: row.get("updated_at"),
            revoked_at: row.get("revoked_at"),
            expires_at: row.get("expires_at"),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ConsentCollection {
    pub consents: Vec<ConsentState>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentUpdate {
    pub enabled: bool,
    /// The operator's next version. The server refuses to move backwards.
    pub version: i32,
}

/// `GET /v1/devices/me/consents` — the device's own state, nothing else.
pub async fn list_own_consents(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<DeviceIdentity>,
) -> Response {
    match state
        .database
        .list_consents(identity.tenant_id, identity.device_id)
        .await
    {
        Ok(consents) => Json(ConsentCollection { consents }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `PUT /v1/admin/devices/{device_id}/consents/{category}`
///
/// The tenant is not taken from the path or the body: it is the admin's own tenant.
/// That is what keeps an operator of tenant A out of tenant B.
pub async fn set_device_consent(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path((device_id, category)): Path<(Uuid, String)>,
    Json(update): Json<ConsentUpdate>,
) -> Response {
    if !admin.may_set_consent() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not change consent.")
            .into_response();
    }
    if !CATEGORIES.contains(&category.as_str()) {
        return Problem::bad_request("unknown consent category").into_response();
    }
    if update.version < 1 {
        return Problem::bad_request("version must be at least 1").into_response();
    }

    match state
        .database
        .set_consent(
            admin.tenant_id,
            device_id,
            &category,
            update.enabled,
            update.version,
            &admin.actor(),
        )
        .await
    {
        Ok(state_row) => (StatusCode::OK, Json(state_row)).into_response(),
        Err(Error::Database(detail)) => {
            // The database raises distinguishable messages for distinguishable reasons. The
            // operator needs to know whether a version is unpublished or a device is foreign -
            // the previous version answered "409 consent could not be set" for both, which sent
            // whoever hit it looking in the wrong place. Only our own known messages are passed
            // on; anything else stays a generic refusal so a driver error cannot leak.
            let known = [
                (
                    "is not published",
                    "consent-version-unpublished",
                    "That consent version has no published text. Publish it first.",
                ),
                (
                    "must increase",
                    "consent-version-not-advancing",
                    "The consent version must be higher than the current one.",
                ),
                (
                    "does not belong to this tenant",
                    "consent-device-foreign",
                    "The device does not belong to this tenant.",
                ),
                (
                    "unknown consent category",
                    "consent-category-unknown",
                    "That consent category does not exist.",
                ),
            ];
            for (needle, code, message) in known {
                if detail.contains(needle) {
                    return Problem::new(code, message, 409).into_response();
                }
            }
            Problem::new("consent-rejected", "Consent could not be set", 409)
                .with_detail("The write was refused.")
                .into_response()
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// Read the consent the intake path compares against.
pub async fn active_version(
    database: &Database,
    tenant_id: Uuid,
    device_id: Uuid,
    category: &str,
) -> Result<Option<i32>, Error> {
    database
        .active_consent_version(tenant_id, device_id, category)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_category_list_matches_the_contract() {
        // the confirmed request schema enumerates exactly these four
        assert_eq!(CATEGORIES.len(), 4);
        assert!(CATEGORIES.contains(&"security_event"));
        assert!(!CATEGORIES.contains(&"keystrokes"));
    }

    #[test]
    fn a_consent_update_rejects_unknown_fields() {
        let parsed = serde_json::from_str::<ConsentUpdate>(r#"{"enabled":true,"version":2}"#);
        assert!(parsed.is_ok());

        let parsed = serde_json::from_str::<ConsentUpdate>(
            r#"{"enabled":true,"version":2,"tenant_id":"00000000-0000-0000-0000-000000000000"}"#,
        );
        // a client must not be able to name the tenant
        assert!(parsed.is_err());
    }
}
