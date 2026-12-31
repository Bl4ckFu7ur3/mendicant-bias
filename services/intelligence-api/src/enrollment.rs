//! Device enrollment: invitation, claim, finalisation.
//!
//! The three steps and what each one proves:
//!
//! 1. **Invitation** (`POST /v1/device-enrollments`, operator certificate). The
//!    operator issues a single-use secret. Only its SHA-256 hash is stored; the
//!    secret is returned once and cannot be recovered.
//! 2. **Claim** (`POST /v1/device-enrollments/claim`, CA-valid certificate). The
//!    device presents the secret and receives a challenge (a nonce) that binds the
//!    two steps together.
//! 3. **Finalisation** (`POST /v1/device-enrollments/complete`, CA-valid
//!    certificate). The device presents secret + challenge; the server binds the
//!    fingerprint of its verified certificate to a new device.
//!
//! **Key possession is the TLS handshake.** A device cannot reach these endpoints
//! without completing mTLS with the certificate whose fingerprint is being enrolled,
//! so no signature in the body could add anything: whoever holds the key already
//! proved it. The challenge is not a proof of possession - it prevents skipping the
//! claim step and stops a nonce from being reused.
//!
//! These endpoints accept a certificate that is **not yet registered**, which is the
//! whole point. They are strictly separate from `/v1/*`: a certificate that is
//! CA-valid but unknown can reach enrollment and nothing else.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::http::ClientFingerprint;
use crate::http::{AdminIdentity, AppState, Problem};

/// How long an invitation stays valid.
pub const INVITATION_TTL_MINUTES: i64 = 15;

#[derive(Debug, Serialize)]
pub struct Invitation {
    /// Returned exactly once. The server stores only its hash.
    pub secret: String,
    pub enrollment_id: uuid::Uuid,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationRequest {
    pub label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub secret: String,
}

#[derive(Debug, Serialize)]
pub struct Challenge {
    pub challenge: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    pub secret: String,
    pub challenge: String,
    pub client_version: String,
}

#[derive(Debug, Serialize)]
pub struct Enrolled {
    pub device_id: uuid::Uuid,
    pub tenant_id: uuid::Uuid,
    pub status: String,
}

fn hash_secret(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

fn new_secret() -> String {
    // 32 bytes of randomness from the OS, hex encoded
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    hex::encode(bytes)
}

/// `POST /v1/device-enrollments` — operator issues a single-use invitation.
pub async fn create_invitation(
    State(state): State<Arc<AppState>>,
    axum::Extension(admin): axum::Extension<AdminIdentity>,
    Json(request): Json<InvitationRequest>,
) -> Response {
    if !admin.may_enroll() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not issue invitations.")
            .into_response();
    }
    let label = request.label.trim();
    if label.is_empty() || label.chars().count() > 128 {
        return Problem::bad_request("label must be between 1 and 128 characters").into_response();
    }

    let secret = new_secret();
    let secret_hash = hash_secret(&secret);

    match state
        .database
        .create_invitation(
            admin.tenant_id,
            &secret_hash,
            &admin.actor(),
            label,
            INVITATION_TTL_MINUTES,
        )
        .await
    {
        Ok((enrollment_id, expires_at)) => (
            StatusCode::CREATED,
            Json(Invitation {
                secret,
                enrollment_id,
                expires_at,
            }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /v1/device-enrollments/claim` — the device exchanges the secret for a nonce.
pub async fn claim(
    State(state): State<Arc<AppState>>,
    // The fingerprint is not used here on purpose: the claim only proves that the
    // caller holds a CA-valid certificate and knows the secret. The binding of the
    // fingerprint happens at completion, so an abandoned claim leaves no device.
    axum::Extension(_fingerprint): axum::Extension<ClientFingerprint>,
    Json(request): Json<ClaimRequest>,
) -> Response {
    let challenge = new_secret();
    let secret_hash = hash_secret(request.secret.trim());

    match state
        .database
        .claim_invitation(&secret_hash, &challenge)
        .await
    {
        Ok(Some((_enrollment_id, expires_at))) => Json(Challenge {
            challenge,
            expires_at,
        })
        .into_response(),
        // unknown, expired, used or exhausted: all the same answer
        Ok(None) => Problem::new("invalid-invitation", "Invitation not usable", 403)
            .with_detail("The invitation is unknown, expired, already used or out of attempts.")
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /v1/device-enrollments/complete` — bind the verified fingerprint to a device.
pub async fn complete(
    State(state): State<Arc<AppState>>,
    axum::Extension(fingerprint): axum::Extension<ClientFingerprint>,
    Json(request): Json<CompleteRequest>,
) -> Response {
    let version = request.client_version.trim();
    if version.is_empty() || version.chars().count() > 32 {
        return Problem::bad_request("client_version must be between 1 and 32 characters")
            .into_response();
    }

    let secret_hash = hash_secret(request.secret.trim());

    match state
        .database
        .complete_enrollment(&secret_hash, &request.challenge, &fingerprint.0, version)
        .await
    {
        Ok(Some(enrolled)) => (StatusCode::CREATED, Json(enrolled)).into_response(),
        Ok(None) => Problem::new(
            "enrollment-failed",
            "Enrollment could not be completed",
            403,
        )
        .with_detail(
            "The invitation, the challenge or the certificate did not match, or the \
                 certificate is already bound to another device.",
        )
        .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_long_and_distinct() {
        let first = new_secret();
        let second = new_secret();
        assert_eq!(first.len(), 64);
        assert_ne!(first, second, "two secrets must not collide");
        assert!(crate::identity::is_sha256_hex(&first));
    }

    #[test]
    fn the_hash_is_stable_and_does_not_reveal_the_secret() {
        let secret = "0123456789abcdef0123456789abcdef";
        let hash = hash_secret(secret);
        assert_eq!(hash, hash_secret(secret));
        assert!(!hash.contains(secret));
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn the_invitation_lifetime_is_the_documented_value() {
        assert_eq!(INVITATION_TTL_MINUTES, 15);
    }
}
