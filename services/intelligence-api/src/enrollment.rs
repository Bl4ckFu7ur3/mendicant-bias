//! Device enrollment: invitation, challenge, signed proof, finalisation.
//!
//! The four steps and what each one proves:
//!
//! 1. **Invitation** (`POST /v1/device-enrollments`, operator certificate). A single-use
//!    secret with a 15-minute lifetime; only its SHA-256 hash is stored.
//! 2. **Claim** (`POST /v1/device-enrollments/claim`, CA-valid certificate). The device
//!    presents the secret **and its Ed25519 public key** and receives a challenge.
//! 3. **Proof** — the device signs the challenge with a private key that never leaves it.
//!    This answers a different question than the TLS handshake: the handshake proves
//!    possession of the *certificate* key, the signature proves possession of the device
//!    *account* key, which survives certificate renewal.
//! 4. **Finalisation** (`POST /v1/device-enrollments/complete`). The service verifies the
//!    signature against the key stored at claim time, then calls the six-argument database
//!    function, which re-checks invitation, expiry, challenge, tenant and fingerprint
//!    uniqueness in one statement.
//!
//! The five-argument finalisation overload was removed in migration 0012 and must not come
//! back; migration 0014 asserts exactly one overload exists.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::http::{AdminIdentity, AppState, ClientFingerprint, Problem};

/// How long an invitation stays valid.
pub const INVITATION_TTL_MINUTES: i64 = 15;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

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
    /// Base64 Ed25519 public key (32 bytes). The private half never leaves the device.
    pub public_key: String,
}

#[derive(Debug, Serialize)]
pub struct Challenge {
    pub challenge: String,
    pub expires_at: DateTime<Utc>,
    /// Echoed so the client can bind the signature to this algorithm.
    pub algorithm: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    pub secret: String,
    pub challenge: String,
    /// Base64 Ed25519 signature (64 bytes) over the challenge bytes.
    pub signature: String,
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
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    hex::encode(bytes)
}

/// Parse a base64 Ed25519 public key. `None` for anything that is not exactly a valid
/// 32-byte point - a malformed key must never reach the database.
pub fn parse_public_key(encoded: &str) -> Option<VerifyingKey> {
    let raw = b64().decode(encoded.trim()).ok()?;
    let bytes: [u8; 32] = raw.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Verify a signature over the challenge.
///
/// Dalek's `Verifier` rejects malleable encodings; the strict variant is chosen
/// deliberately, because a signature that verifies under a malleable encoding is not a
/// proof of the private key.
pub fn verify_challenge_signature(
    public_key: &VerifyingKey,
    challenge: &str,
    signature_b64: &str,
) -> bool {
    let Ok(signature_bytes) = b64().decode(signature_b64.trim()) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(signature_bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&bytes);
    public_key.verify(challenge.as_bytes(), &signature).is_ok()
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

/// `POST /v1/device-enrollments/claim` — secret + public key in, challenge out.
pub async fn claim(
    State(state): State<Arc<AppState>>,
    // The fingerprint is not used here on purpose: the claim proves that the caller holds
    // a CA-valid certificate and knows the secret. The binding happens at completion, so
    // an abandoned claim leaves no device behind.
    axum::Extension(_fingerprint): axum::Extension<ClientFingerprint>,
    Json(request): Json<ClaimRequest>,
) -> Response {
    // A malformed key is refused before the invitation is touched: five attempts are
    // scarce and a typo must not consume one.
    let public_key = match parse_public_key(&request.public_key) {
        Some(key) => key,
        None => {
            return Problem::bad_request("public_key must be a base64 Ed25519 key").into_response()
        }
    };
    // Store the canonical encoding, not whatever the client sent: two encodings of the
    // same key must not be able to consume two invitations.
    let canonical = b64().encode(public_key.to_bytes());

    let challenge = new_secret();
    let secret_hash = hash_secret(request.secret.trim());

    match state
        .database
        .claim_invitation(&secret_hash, &challenge, &canonical)
        .await
    {
        Ok(Some((_enrollment_id, expires_at))) => Json(Challenge {
            challenge,
            expires_at,
            algorithm: "ed25519",
        })
        .into_response(),
        // unknown, expired, used or exhausted: all the same answer
        Ok(None) => Problem::new("invalid-invitation", "Invitation not usable", 403)
            .with_detail("The invitation is unknown, expired, already used or out of attempts.")
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /v1/device-enrollments/complete` — signed challenge in, device out.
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

    // The key is read back from the invitation, never from the request: a client cannot
    // present one key at claim time and another at completion.
    let stored_key = match state.database.enrollment_public_key(&secret_hash).await {
        Ok(Some(key)) => key,
        Ok(None) => {
            return Problem::new(
                "enrollment-failed",
                "Enrollment could not be completed",
                403,
            )
            .with_detail("The invitation is unknown, expired or already used.")
            .into_response()
        }
        Err(error) => return Problem::from(error).into_response(),
    };

    let Some(verifying_key) = parse_public_key(&stored_key) else {
        // A stored key that does not parse is a server-side inconsistency, not a client
        // error - the caller learns nothing about it.
        return Problem::internal().into_response();
    };

    if !verify_challenge_signature(&verifying_key, &request.challenge, &request.signature) {
        return Problem::new("invalid-proof", "Challenge signature is not valid", 403)
            .with_detail("The signature does not verify against the key presented at claim time.")
            .into_response();
    }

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
    use ed25519_dalek::{Signer, SigningKey};

    fn keypair() -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public = b64().encode(signing.verifying_key().to_bytes());
        (signing, public)
    }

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
        assert_eq!(hash_secret(secret), hash_secret(secret));
        assert!(!hash_secret(secret).contains(secret));
    }

    #[test]
    fn a_valid_signature_verifies() {
        let (signing, public) = keypair();
        let key = parse_public_key(&public).expect("valid key");
        let challenge = "challenge-abc";
        let signature = b64().encode(signing.sign(challenge.as_bytes()).to_bytes());
        assert!(verify_challenge_signature(&key, challenge, &signature));
    }

    #[test]
    fn a_signature_over_a_different_challenge_fails() {
        let (signing, public) = keypair();
        let key = parse_public_key(&public).expect("valid key");
        let signature = b64().encode(signing.sign(b"challenge-abc").to_bytes());
        assert!(!verify_challenge_signature(
            &key,
            "challenge-xyz",
            &signature
        ));
    }

    #[test]
    fn a_signature_from_another_key_fails() {
        let (_signing, public) = keypair();
        let key = parse_public_key(&public).expect("valid key");
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let signature = b64().encode(other.sign(b"challenge-abc").to_bytes());
        assert!(!verify_challenge_signature(
            &key,
            "challenge-abc",
            &signature
        ));
    }

    #[test]
    fn malformed_input_is_rejected_without_panicking() {
        assert!(parse_public_key("not-base64").is_none());
        assert!(parse_public_key("").is_none());
        assert!(parse_public_key(&b64().encode([1u8; 31])).is_none());

        let (_, public) = keypair();
        let key = parse_public_key(&public).expect("valid key");
        for bad in ["", "!!!", &b64().encode([0u8; 63])] {
            assert!(!verify_challenge_signature(&key, "c", bad));
        }
    }

    #[test]
    fn the_invitation_lifetime_is_the_documented_value() {
        assert_eq!(INVITATION_TTL_MINUTES, 15);
    }
}
