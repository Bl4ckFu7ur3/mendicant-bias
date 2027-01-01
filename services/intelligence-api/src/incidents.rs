//! Incident intake: the write path from an enrolled device.
//!
//! The rules that shape this module, in order of how much damage they prevent:
//
// 1. **The tenant and the device come from the authenticated identity.** No field
//    of the request can name them. A device cannot report for another device, let
//    alone another tenant.
//    (`centre') The body is capped before JSON parsing, so a 100 MB payload is
//    refused with 413 without ever being deserialized.
// 3. **Consent is server-side.** The submission carries a `consent_version`; the
//    server compares it with its own record for that device and category. A client
//    cannot grant itself consent by sending a version.
// 4. **Nothing a device sends changes global intelligence.** An accepted report is
//    stored as `quarantined` and, if it is worth looking at, attached to a research
//    case. Publication is a separate, human-gated path.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::db::Database;
use crate::error::Error;
use crate::http::{AppState, Problem};
use crate::identity::DeviceIdentity;
use crate::model::{IndicatorPackage, Indicators};

/// Hard ceiling before any parsing. The contract says 64 KiB.
pub const MAX_BODY_BYTES: usize = 65_536;

/// Categories a device may report, mirroring the confirmed request schema.
const CATEGORIES: &[&str] = &[
    "security_event",
    "process_metadata",
    "network_metadata",
    "package_inventory",
];

const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentSubmission {
    pub schema_version: String,
    pub consent_version: i32,
    pub category: String,
    pub occurred_at: DateTime<Utc>,
    pub summary: String,
    pub client_event_id: String,
    #[serde(default)]
    pub indicators: IncidentPayload,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentPayload {
    #[serde(default)]
    pub hashes: Vec<String>,
    #[serde(default)]
    pub packages: Vec<IndicatorPackage>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Serialize)]
pub struct Accepted {
    pub incident_id: uuid::Uuid,
    pub status: String,
    pub received_at: DateTime<Utc>,
    pub duplicate: bool,
}

/// `POST /v1/incidents`
///
/// The body is read with an explicit limit rather than through the JSON extractor,
/// so an oversized request is refused before a single byte is parsed.
pub async fn submit_incident(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<DeviceIdentity>,
    // `Bytes` under `DefaultBodyLimit` yields a rejection (not a response), so the
    // 413 can be shaped as problem+json instead of axum's plain-text default.
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    // Rate limit per device, after the body limit and before any database work: a device
    // that floods the intake must not turn into a database load problem.
    let key = format!("intake:{}", identity.device_id);
    if let crate::ratelimit::Decision::Denied { retry_after } = state.limits.intake.check(&key) {
        return crate::http::too_many_requests(retry_after);
    }

    let body = match body {
        Ok(body) => body,
        Err(_) => return Problem::payload_too_large(MAX_BODY_BYTES).into_response(),
    };

    // Second, explicit check: not redundant with the limit layer, because this one
    // names the contract value at the point where it matters.
    if body.len() > MAX_BODY_BYTES {
        return Problem::payload_too_large(MAX_BODY_BYTES).into_response();
    }

    let submission: Submission = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            // Never echo the parser's message: it quotes the payload.
            return Problem::bad_request("the body is not valid JSON for this endpoint")
                .into_response();
        }
    };

    match ingest(&state.database, &identity, submission).await {
        Ok(Some(accepted)) => (StatusCode::ACCEPTED, axum::Json(accepted)).into_response(),
        Ok(None) => Problem::new("consent-missing", "Consent required", 403)
            .with_detail(
                "No active consent for this device and category, or the version does not match.",
            )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

type Submission = IncidentSubmission;

/// Validate, check consent, deduplicate, store, audit.
///
/// Returns `Ok(None)` when consent is missing or stale - the caller answers 403
/// without revealing whether the device exists in another tenant.
async fn ingest(
    database: &Database,
    identity: &DeviceIdentity,
    submission: IncidentSubmission,
) -> Result<Option<Accepted>, Error> {
    validate(&submission)?;

    // Consent is decided by the database, in one question: is this device's agreement the
    // *current* one? That covers the row, the revocation, the expiry, the submitted version
    // and - the part that was missing - whether a newer consent text has been published
    // since. Comparing only against the device's own row meant publishing v2 changed nothing.
    let current = database
        .consent_is_current(
            identity.tenant_id,
            identity.device_id,
            &submission.category,
            submission.consent_version,
        )
        .await?;
    if !current {
        return Ok(None);
    }

    let indicators = Indicators {
        hashes: submission.indicators.hashes.clone(),
        packages: submission.indicators.packages.clone(),
        ports: submission.indicators.ports.clone(),
    };

    // The dedup fingerprint is computed server-side from the fields that define the
    // event, so a client cannot suppress another report by guessing an id.
    let dedup_hash = dedup_fingerprint(&submission);

    let stored = database
        .insert_incident(
            identity.tenant_id,
            identity.device_id,
            &submission.category,
            SCHEMA_VERSION,
            submission.occurred_at,
            &submission.summary,
            &serde_json::to_value(&indicators).unwrap_or_default(),
            submission.consent_version,
            &submission.client_event_id,
            &dedup_hash,
        )
        .await?;

    let (incident_id, received_at, duplicate) = stored;

    if !duplicate {
        // An accepted report becomes a quarantined research case. It never touches
        // public intelligence.
        database
            .quarantine_incident(identity.tenant_id, incident_id)
            .await?;
    }

    Ok(Some(Accepted {
        incident_id,
        status: "quarantined".to_string(),
        received_at,
        duplicate,
    }))
}

fn validate(submission: &IncidentSubmission) -> Result<(), Error> {
    if submission.schema_version != SCHEMA_VERSION {
        return Err(Error::Validation(format!(
            "schema_version must be {SCHEMA_VERSION}"
        )));
    }
    if !CATEGORIES.contains(&submission.category.as_str()) {
        return Err(Error::Validation("unknown category".to_string()));
    }
    let summary_length = submission.summary.trim().chars().count();
    if summary_length == 0 || summary_length > 2000 {
        return Err(Error::Validation(
            "summary must be between 1 and 2000 characters".to_string(),
        ));
    }
    let client_id_length = submission.client_event_id.chars().count();
    if !(16..=128).contains(&client_id_length) {
        return Err(Error::Validation(
            "client_event_id must be between 16 and 128 characters".to_string(),
        ));
    }
    if submission.consent_version < 1 {
        return Err(Error::Validation(
            "consent_version must be at least 1".to_string(),
        ));
    }
    if submission.indicators.hashes.len() > 64
        || submission.indicators.packages.len() > 64
        || submission.indicators.ports.len() > 64
    {
        return Err(Error::Validation(
            "indicators may hold at most 64 entries each".to_string(),
        ));
    }
    for hash in &submission.indicators.hashes {
        let value = hash.strip_prefix("sha256:").unwrap_or(hash);
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Validation(
                "hashes must be sha256 hex digests".to_string(),
            ));
        }
    }
    if submission.occurred_at > Utc::now() {
        // A clock skew of a few minutes is normal; a date in the future is not.
        return Err(Error::Validation(
            "occurred_at must not be in the future".to_string(),
        ));
    }
    Ok(())
}

/// Stable fingerprint of the event, computed from what the device reported.
fn dedup_fingerprint(submission: &IncidentSubmission) -> String {
    let mut hasher = Sha256::new();
    hasher.update(submission.category.as_bytes());
    hasher.update(b"\x00");
    hasher.update(submission.occurred_at.to_rfc3339().as_bytes());
    hasher.update(b"\x00");
    hasher.update(submission.summary.trim().as_bytes());
    hasher.update(b"\x00");
    hasher.update(submission.client_event_id.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submission() -> IncidentSubmission {
        IncidentSubmission {
            schema_version: "1.0".to_string(),
            consent_version: 1,
            category: "security_event".to_string(),
            occurred_at: Utc::now() - chrono::Duration::minutes(5),
            summary: "unexpected listener on 4444".to_string(),
            client_event_id: "client-event-0000000001".to_string(),
            indicators: IncidentPayload {
                hashes: vec!["a".repeat(64)],
                packages: vec![],
                ports: vec![4444],
            },
        }
    }

    #[test]
    fn a_well_formed_submission_passes_validation() {
        validate(&submission()).expect("valid");
    }

    #[test]
    fn the_schema_version_is_pinned() {
        let mut value = submission();
        value.schema_version = "2.0".to_string();
        assert!(validate(&value).is_err());
    }

    #[test]
    fn unknown_categories_are_rejected() {
        let mut value = submission();
        value.category = "keystrokes".to_string();
        assert!(validate(&value).is_err());
    }

    #[test]
    fn summary_and_client_id_bounds_are_enforced() {
        let mut value = submission();
        value.summary = "   ".to_string();
        assert!(validate(&value).is_err());

        let mut value = submission();
        value.summary = "x".repeat(2001);
        assert!(validate(&value).is_err());

        let mut value = submission();
        value.client_event_id = "short".to_string();
        assert!(validate(&value).is_err());
    }

    #[test]
    fn hashes_must_be_sha256_digests() {
        let mut value = submission();
        value.indicators.hashes = vec!["abc123".to_string()];
        assert!(validate(&value).is_err());

        // the schema allows the sha256: prefix
        let mut value = submission();
        value.indicators.hashes = vec![format!("sha256:{}", "b".repeat(64))];
        validate(&value).expect("prefixed digest is valid");
    }

    #[test]
    fn a_future_timestamp_is_rejected() {
        let mut value = submission();
        value.occurred_at = Utc::now() + chrono::Duration::hours(1);
        assert!(validate(&value).is_err());
    }

    #[test]
    fn indicator_lists_are_bounded() {
        let mut value = submission();
        value.indicators.ports = vec![1; 65];
        assert!(validate(&value).is_err());
    }

    #[test]
    fn the_dedup_fingerprint_is_stable_and_specific() {
        let value = submission();
        assert_eq!(dedup_fingerprint(&value), dedup_fingerprint(&value));

        let mut other = submission();
        other.summary = "something else".to_string();
        assert_ne!(dedup_fingerprint(&value), dedup_fingerprint(&other));
    }

    #[test]
    fn the_body_limit_is_the_contract_value() {
        assert_eq!(MAX_BODY_BYTES, 65_536);
    }
}
