//! Device identity for the API.
//!
//! The only source of identity is the client certificate the TLS stack verified.
//! Its SHA-256 fingerprint is looked up in `tenant_data`, and the result is either
//! one active device with its tenant, or nothing.
//!
//! Deliberately absent:
//!
//! * any header (`X-Forwarded-Client-Cert`, `X-SSL-Client-*`, `Forwarded`) - those
//!   are attacker-controlled strings, not identity;
//! * any fallback to an anonymous or default tenant - an unresolved identity is an
//!   error, never "some tenant";
//! * any trust in the certificate subject or CN. The chain proves the certificate
//!   came from the operator's CA; only the fingerprint maps it to a device.

use crate::db::Database;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A device that a verified certificate resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub tenant_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
}

/// SHA-256 of a DER-encoded certificate, lowercase hex.
///
/// This is the value stored in `device.certificate_fingerprint` and the only thing
/// the database is asked about.
pub fn fingerprint_of_der(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hex::encode(hasher.finalize())
}

impl DeviceIdentity {
    /// Resolve a verified fingerprint. `None` when no active device owns it.
    pub async fn resolve(database: &Database, fingerprint: &str) -> Result<Option<Self>> {
        // Reject anything that is not a lowercase hex SHA-256 before touching the
        // database: an empty string or a wildcard must never reach the lookup.
        if !is_sha256_hex(fingerprint) {
            return Ok(None);
        }

        let client = database
            .pool()
            .get()
            .await
            .map_err(|_| Error::Database("connection pool unavailable".to_string()))?;
        let rows = client
            .query(
                "SELECT tenant_id, device_id, status
                   FROM tenant_data.resolve_device($1)",
                &[&fingerprint],
            )
            .await?;

        match rows.first() {
            None => Ok(None),
            Some(row) => {
                let status: String = row.get("status");
                if status != "active" {
                    // A revoked device keeps its fingerprint but must not act.
                    return Ok(None);
                }
                Ok(Some(Self {
                    tenant_id: row.get("tenant_id"),
                    device_id: row.get("device_id"),
                }))
            }
        }
    }
}

/// 64 lowercase hex characters.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Resolve an enrollment by its secret hash, before any tenant context exists.
///
/// Returns `None` for unknown secrets and for invitations that are expired or
/// already used - the caller must not be able to tell those apart.
pub async fn resolve_enrollment(
    database: &Database,
    secret_hash: &str,
) -> Result<Option<(Uuid, Uuid)>> {
    if secret_hash.is_empty() || secret_hash.len() > 128 {
        return Ok(None);
    }
    let client = database
        .pool()
        .get()
        .await
        .map_err(|_| Error::Database("connection pool unavailable".to_string()))?;
    let rows = client
        .query(
            "SELECT enrollment_id, tenant_id, expired, used
               FROM tenant_data.resolve_enrollment($1)",
            &[&secret_hash],
        )
        .await?;

    match rows.first() {
        None => Ok(None),
        Some(row) => {
            let expired: bool = row.get("expired");
            let used: bool = row.get("used");
            if expired || used {
                return Ok(None);
            }
            Ok(Some((row.get("tenant_id"), row.get("enrollment_id"))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_lowercase_hex_sha256() {
        let fingerprint = fingerprint_of_der(b"certificate-bytes");
        assert_eq!(fingerprint.len(), 64);
        assert!(is_sha256_hex(&fingerprint));
        // deterministic
        assert_eq!(fingerprint, fingerprint_of_der(b"certificate-bytes"));
        // different input, different fingerprint
        assert_ne!(fingerprint, fingerprint_of_der(b"certificate-byteS"));
    }

    #[test]
    fn empty_and_short_values_are_not_fingerprints() {
        for value in ["", "abc", "zzzz", &"A".repeat(64)] {
            assert!(!is_sha256_hex(value), "{value} must not be accepted");
        }
    }
}
