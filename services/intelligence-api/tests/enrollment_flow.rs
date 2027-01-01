//! Enrollment end to end against a real database: invitation, claim, completion,
//! and the boundary that keeps an unregistered certificate out of `/v1`.

use intelligence_api::db::Database;
use std::path::Path;
use uuid::Uuid;

async fn connect() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL")
        .or_else(|_| std::env::var("MB_TEST_DATABASE_URL"))
        .ok()?;
    Some(Database::connect(&url, 8).expect("connect"))
}

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

async fn seed_tenant(db: &Database) -> Uuid {
    let tenant = Uuid::new_v4();
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'enrollment')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    tenant
}

/// A real, strong Ed25519 key in base64 - the database now refuses anything else.
fn device_key() -> String {
    use base64::Engine as _;
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes())
}

fn hash(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

/// Create an invitation and return (secret_hash, secret).
async fn invite(db: &Database, tenant: Uuid) -> (String, String) {
    let secret = format!("{}", Uuid::new_v4());
    let secret_hash = hash(&secret);
    db.create_invitation(tenant, &secret_hash, "admin:test", "laptop", 15)
        .await
        .expect("invitation");
    (secret_hash, secret)
}

#[tokio::test]
async fn the_full_flow_enrolls_one_device() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let tenant = seed_tenant(&db).await;
    let (secret_hash, _secret) = invite(&db, tenant).await;

    // claim returns a challenge
    let (enrollment_id, _expires) = db
        .claim_invitation(&secret_hash, "challenge-1", &device_key())
        .await
        .expect("claim")
        .expect("invitation must be usable");
    assert_ne!(enrollment_id, Uuid::nil());

    // complete binds the fingerprint
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let enrolled = db
        .complete_enrollment(&secret_hash, "challenge-1", &fingerprint, "0.1.0")
        .await
        .expect("complete")
        .expect("enrollment must succeed");

    assert_eq!(enrolled.tenant_id, tenant);
    assert_eq!(enrolled.status, "active");

    // the device now resolves - which is what unlocks /v1
    let identity = intelligence_api::identity::DeviceIdentity::resolve(&db, &fingerprint)
        .await
        .expect("resolve");
    assert!(identity.is_some(), "the enrolled fingerprint must resolve");
}

#[tokio::test]
async fn a_second_completion_with_the_same_invitation_fails() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let tenant = seed_tenant(&db).await;
    let (secret_hash, _) = invite(&db, tenant).await;

    db.claim_invitation(&secret_hash, "challenge-1", &device_key())
        .await
        .expect("claim");
    let first = db
        .complete_enrollment(
            &secret_hash,
            "challenge-1",
            &format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            "0.1.0",
        )
        .await
        .expect("complete");
    assert!(first.is_some());

    // the invitation is consumed: claim and complete must both refuse
    assert!(
        db.claim_invitation(&secret_hash, "challenge-2", &device_key())
            .await
            .expect("claim")
            .is_none(),
        "a used invitation must not be claimable"
    );
    let second = db
        .complete_enrollment(
            &secret_hash,
            "challenge-1",
            &format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            "0.1.0",
        )
        .await
        .expect("complete");
    assert!(
        second.is_none(),
        "a used invitation must not complete again"
    );
}

#[tokio::test]
async fn a_wrong_challenge_does_not_consume_the_invitation() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let tenant = seed(&db).await;
    let (secret_hash, _) = seed_invitation(&db, tenant).await;

    db.claim_invitation(&secret_hash, "right-challenge", &device_key())
        .await
        .expect("claim");

    // wrong challenge: no device, invitation stays usable
    let refused = db
        .complete_enrollment(
            &secret_hash,
            "wrong-challenge",
            &format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            "0.1.0",
        )
        .await
        .expect("complete");
    assert!(refused.is_none(), "a wrong challenge must not enroll");

    // the correct challenge still works
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let enrolled = db
        .complete_enrollment(&secret_hash, "right-challenge", &fingerprint, "0.1.0")
        .await
        .expect("complete");
    assert!(
        enrolled.is_some(),
        "a refused attempt must not have consumed the invitation"
    );
}

#[tokio::test]
async fn an_unknown_secret_never_resolves() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let unknown = hash("no-such-secret");
    assert!(db
        .claim_invitation(&unknown, "c", &device_key())
        .await
        .expect("claim")
        .is_none());
    assert!(db
        .complete_enrollment(
            &unknown,
            "c",
            &format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            "0.1.0"
        )
        .await
        .expect("complete")
        .is_none());
}

#[tokio::test]
async fn an_expired_invitation_cannot_be_used() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let tenant = seed_tenant(&db).await;

    let secret = format!("{}", Uuid::new_v4());
    let secret_hash = hash(&secret);
    // created and expired in the past, but expires_at > created_at holds
    db.pool()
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

    assert!(
        db.claim_invitation(&secret_hash, "c", &device_key())
            .await
            .expect("claim")
            .is_none(),
        "an expired invitation must not be claimable"
    );
}

#[tokio::test]
async fn a_fingerprint_bound_once_cannot_enroll_again() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let tenant = seed(&db).await;

    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());

    // first enrollment with this certificate
    let (first_hash, _) = seed_invitation(&db, tenant).await;
    db.claim_invitation(&first_hash, "c1", &device_key())
        .await
        .expect("claim");
    assert!(db
        .complete_enrollment(&first_hash, "c1", &fingerprint, "0.1.0")
        .await
        .expect("complete")
        .is_some());

    // a second invitation cannot bind the same certificate to another device
    let (second_hash, _) = seed_invitation(&db, tenant).await;
    db.claim_invitation(&second_hash, "c2", &device_key())
        .await
        .expect("claim");
    let second = db
        .complete_enrollment(&second_hash, "c2", &fingerprint, "0.1.0")
        .await
        .expect("complete");
    assert!(
        second.is_none(),
        "one certificate must belong to exactly one device"
    );
}

/// Both helpers below exist so the two tests above stay readable.
async fn seed(db: &Database) -> Uuid {
    seed_tenant(db).await
}

async fn seed_invitation(db: &Database, tenant: Uuid) -> (String, String) {
    invite(db, tenant).await
}
