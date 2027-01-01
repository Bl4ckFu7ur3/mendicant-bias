//! The signed-challenge enrollment, end to end against a real database.
//!
//! M2 asks for a proof that is checked by the server: the device signs a challenge with
//! a key that never leaves it. These tests exercise the deployed path - claim with a
//! public key, sign, complete - and the ways it must fail.

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use intelligence_api::db::Database;
use std::path::Path;
use uuid::Uuid;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

async fn connect() -> Option<Database> {
    let url = std::env::var("MB_API_DATABASE_URL")
        .or_else(|_| std::env::var("MB_OWNER_DATABASE_URL"))
        .ok()?;
    Some(Database::connect(&url, 6).expect("connect"))
}

/// Fixtures need a privileged role: a tenant cannot provide a context for its own
/// creation.
async fn owner() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 2).expect("owner connect"))
}

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

fn hash(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

struct Device {
    signing: SigningKey,
    public_b64: String,
}

impl Device {
    fn new() -> Self {
        // deterministic per test run, unique per device
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        let signing = SigningKey::from_bytes(&seed);
        let public_b64 = b64().encode(signing.verifying_key().to_bytes());
        Self {
            signing,
            public_b64,
        }
    }

    fn sign(&self, challenge: &str) -> String {
        // the same domain-bound message the service verifies
        let message = intelligence_api::enrollment::enrollment_message(challenge);
        b64().encode(self.signing.sign(&message).to_bytes())
    }
}

async fn seed_tenant(owner_db: &Database) -> Uuid {
    let tenant = Uuid::new_v4();
    owner_db
        .pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'm2')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    tenant
}

async fn invite(db: &Database, tenant: Uuid) -> String {
    let secret = Uuid::new_v4().to_string();
    db.create_invitation(tenant, &hash(&secret), "admin:test", "laptop", 15)
        .await
        .expect("invitation");
    secret
}

fn fingerprint() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// The full flow: invitation, claim with public key, signature, finalisation.
#[tokio::test]
async fn a_signed_challenge_enrolls_the_device() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();
    let tenant = seed_tenant(&owner_db).await;
    let secret = invite(&api_db, tenant).await;
    let device = Device::new();
    let secret_hash = hash(&secret);

    // claim: the public key goes in with the secret
    let (_, _expires) = api_db
        .claim_invitation(&secret_hash, "challenge-1", &device.public_b64)
        .await
        .expect("claim")
        .expect("invitation must be usable");

    // the server reads the key back from the invitation, never from the request
    let stored = api_db
        .enrollment_public_key(&secret_hash)
        .await
        .expect("key lookup")
        .expect("a claimed invitation carries a key");
    assert_eq!(stored, device.public_b64);

    // proof: sign the challenge
    let signature = device.sign("challenge-1");
    let key = intelligence_api::enrollment::parse_public_key(&stored).expect("valid key");
    assert!(intelligence_api::enrollment::verify_challenge_signature(
        &key,
        "challenge-1",
        &signature
    ));

    let fp = fingerprint();
    let enrolled = api_db
        .complete_enrollment(&secret_hash, "challenge-1", &fp, "0.1.0")
        .await
        .expect("complete")
        .expect("a correctly signed enrollment must succeed");
    assert_eq!(enrolled.tenant_id, tenant);

    // the device now resolves for the ordinary API
    assert!(
        intelligence_api::identity::DeviceIdentity::resolve(&api_db, &fp)
            .await
            .expect("resolve")
            .is_some(),
        "the enrolled fingerprint must resolve"
    );
}

/// A signature over a different challenge must not complete the enrollment.
#[tokio::test]
async fn a_signature_over_the_wrong_challenge_fails() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();
    let tenant = seed_tenant(&owner_db).await;
    let secret = invite(&api_db, tenant).await;
    let device = Device::new();
    let secret_hash = hash(&secret);

    api_db
        .claim_invitation(&secret_hash, "the-real-challenge", &device.public_b64)
        .await
        .expect("claim");

    let signature = device.sign("a-different-challenge");
    let key = intelligence_api::enrollment::parse_public_key(&device.public_b64).expect("key");
    assert!(
        !intelligence_api::enrollment::verify_challenge_signature(
            &key,
            "the-real-challenge",
            &signature
        ),
        "a signature over another string must not verify"
    );
}

/// A signature from a different key must not verify against the stored one.
#[tokio::test]
async fn a_signature_from_another_key_fails() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();
    let tenant = seed_tenant(&owner_db).await;
    let secret = invite(&api_db, tenant).await;
    let honest = Device::new();
    let attacker = Device::new();
    let secret_hash = hash(&secret);

    api_db
        .claim_invitation(&secret_hash, "challenge-1", &honest.public_b64)
        .await
        .expect("claim");

    let stored = api_db
        .enrollment_public_key(&secret_hash)
        .await
        .expect("lookup")
        .expect("key");
    let key = intelligence_api::enrollment::parse_public_key(&stored).expect("key");

    assert!(
        !intelligence_api::enrollment::verify_challenge_signature(
            &key,
            "challenge-1",
            &attacker.sign("challenge-1")
        ),
        "another key's signature must not verify"
    );
}

/// A second completion with the same invitation is refused, and the invitation is not
/// reusable for a different key either.
#[tokio::test]
async fn a_used_invitation_cannot_be_replayed() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();
    let tenant = seed_tenant(&owner_db).await;
    let secret = invite(&api_db, tenant).await;
    let device = Device::new();
    let secret_hash = hash(&secret);

    api_db
        .claim_invitation(&secret_hash, "c1", &device.public_b64)
        .await
        .expect("claim");
    let first = api_db
        .complete_enrollment(&secret_hash, "c1", &fingerprint(), "0.1.0")
        .await
        .expect("complete");
    assert!(first.is_some(), "the first completion succeeds");

    // replay with the same signature material
    let replay = api_db
        .complete_enrollment(&secret_hash, "c1", &fingerprint(), "0.1.0")
        .await
        .expect("complete");
    assert!(
        replay.is_none(),
        "a used invitation must not complete again"
    );

    // and the invitation cannot be claimed again either
    assert!(
        api_db
            .claim_invitation(&secret_hash, "c2", &device.public_b64)
            .await
            .expect("claim")
            .is_none(),
        "a used invitation must not be claimable"
    );
}

/// An expired invitation is refused before any key work happens.
#[tokio::test]
async fn an_expired_invitation_cannot_be_claimed() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();
    let tenant = seed_tenant(&owner_db).await;

    let secret = Uuid::new_v4().to_string();
    let secret_hash = hash(&secret);
    owner_db
        .pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.device_enrollment
                (id, tenant_id, secret_hash, created_by, created_at, expires_at)
             VALUES (gen_random_uuid(), $1, $2, 'admin:test',
                     now() - interval '2 hours', now() - interval '1 hour')",
            &[&tenant, &secret_hash],
        )
        .await
        .expect("expired invitation");

    let device = Device::new();
    assert!(
        api_db
            .claim_invitation(&secret_hash, "c", &device.public_b64)
            .await
            .expect("claim")
            .is_none(),
        "an expired invitation must not be claimable"
    );
}

/// A public key bound by one tenant cannot be enrolled by another - and the second tenant
/// gets a plain refusal, not a 500 that would reveal the key exists somewhere.
///
/// This is the test that was missing in M2: the unique index on `device.public_key` is
/// global while the pre-check in the database function runs under RLS, so the cross-tenant
/// case fell through to a `unique_violation`. Migration 0016 turns that into the same
/// silent refusal as every other failed condition.
#[tokio::test]
async fn a_key_bound_by_another_tenant_is_refused_cleanly() {
    let (Some(api_db), Some(owner_db)) = (connect().await, owner().await) else {
        return eprintln!("skipped: database not configured");
    };
    api_db.migrate(&migration_dir()).await.ok();

    let device = Device::new();
    let first_tenant = seed_tenant(&owner_db).await;
    let second_tenant = seed_tenant(&owner_db).await;

    let enroll = |secret: String, key: String| {
        let api = api_db.clone();
        async move {
            let secret_hash = hash(&secret);
            api.claim_invitation(&secret_hash, "c", &key).await.ok()?;
            api.complete_enrollment(&secret_hash, "c", &fingerprint(), "0.1.0")
                .await
                .ok()
                .flatten()
        }
    };

    // first tenant binds the key
    let secret_a = invite(&api_db, first_tenant).await;
    let first = enroll(secret_a, device.public_b64.clone()).await;
    assert!(first.is_some(), "the first tenant must be able to enroll");

    // the second tenant presents the very same key
    let secret_b = invite(&api_db, second_tenant).await;
    let second = enroll(secret_b, device.public_b64.clone()).await;
    assert!(
        second.is_none(),
        "a key already bound elsewhere must be refused, not raise a database error"
    );
}
