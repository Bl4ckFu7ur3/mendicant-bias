//! Enrollment finalisation: exactly-once under concurrency, and no cross-tenant
//! write.
//!
//! Migration #1 (0004) closed the missing idempotency: the original code never set
//! `state`, so two requests could complete the same invitation. Migration
//! #2 (0005) closed a second defect found afterwards: `ON CONFLICT (id) DO UPDATE`
//! let tenant A rewrite tenant B's device by passing its id.
//!
//! Fixtures use the owner connection: a tenant-less insert is rejected by RLS, and
//! these tests are about the finalisation function, not about RLS (which
//! `tenant_isolation.rs` covers).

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

async fn finalize(
    database: &Database,
    enrollment: uuid::Uuid,
    tenant: uuid::Uuid,
    device: uuid::Uuid,
    fingerprint: &str,
) -> usize {
    let client = database.pool().get().await.expect("connection");
    client
        .query(
            "SELECT * FROM tenant_data.finalize_enrollment($1, $2, $3, $4, $5)",
            &[
                &enrollment,
                &tenant,
                &device,
                &fingerprint,
                &"0.1.0".to_string(),
            ],
        )
        .await
        .expect("finalize query")
        .len()
}

async fn seed_tenant(database: &Database) -> Uuid {
    let tenant = Uuid::new_v4();
    let client = database.pool().get().await.expect("connection");
    client
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'test')",
            &[&tenant],
        )
        .await
        .expect("seed tenant");
    tenant
}

async fn seed_tenant_with_device(
    database: &Database,
    fingerprint: &str,
    revoked: bool,
) -> (Uuid, Uuid) {
    let tenant = seed_tenant(database).await;
    let device = Uuid::new_v4();
    let status = if revoked { "revoked" } else { "active" };
    let revoked_at = if revoked { "now()" } else { "NULL" };
    let client = database.pool().get().await.expect("connection");
    client
        .execute(
            &format!(
                "INSERT INTO tenant_data.device
                    (id, tenant_id, public_key_fingerprint, client_version,
                     certificate_fingerprint, status, revoked_at)
                 VALUES ($1, $2, $3, '1.0.0', $3, '{status}', {revoked_at})"
            ),
            &[&device, &tenant, &fingerprint.to_string()],
        )
        .await
        .expect("seed device");
    (tenant, device)
}

async fn seed_invitation(database: &Database, tenant: Uuid) -> Uuid {
    let enrollment = Uuid::new_v4();
    let client = database.pool().get().await.expect("connection");
    client
        .execute(
            "INSERT INTO tenant_data.device_enrollment
                (id, tenant_id, secret_hash, created_by, expires_at, challenge)
             VALUES ($1, $2, $3, 'test', now() + interval '10 minutes', 'challenge')",
            &[&enrollment, &tenant, &format!("secret-{enrollment}")],
        )
        .await
        .expect("seed invitation");
    enrollment
}

async fn device_state(database: &Database, device: Uuid) -> (String, String, String) {
    let client = database.pool().get().await.expect("connection");
    let row = client
        .query_one(
            "SELECT certificate_fingerprint, client_version, status
               FROM tenant_data.device WHERE id = $1",
            &[&device],
        )
        .await
        .expect("read device");
    (
        row.get::<_, Option<String>>("certificate_fingerprint")
            .unwrap_or_default(),
        row.get("client_version"),
        row.get("status"),
    )
}

async fn used(database: &Database, enrollment: Uuid) -> bool {
    let client = database.pool().get().await.expect("connection");
    client
        .query_one(
            "SELECT used_at IS NOT NULL AS used FROM tenant_data.device_enrollment WHERE id = $1",
            &[&enrollment],
        )
        .await
        .expect("read invitation")
        .get("used")
}

// ---------------------------------------------------------------- exactly once

#[tokio::test]
async fn finalization_succeeds_once() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let tenant = seed_tenant(&db).await;
    let enrollment = seed_invitation(&db, tenant).await;
    let first = format!("fp-first-{}", Uuid::new_v4());
    let second = format!("fp-second-{}", Uuid::new_v4());

    assert_eq!(
        finalize(&db, enrollment, tenant, Uuid::new_v4(), &first).await,
        1,
        "first finalisation must succeed"
    );
    assert_eq!(
        finalize(&db, enrollment, tenant, Uuid::new_v4(), &second).await,
        0,
        "a used invitation must not finalise again"
    );
}

#[tokio::test]
async fn concurrent_finalization_allows_exactly_one_winner() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let tenant = seed_tenant(&db).await;
    let enrollment = seed_invitation(&db, tenant).await;

    let mut handles = Vec::new();
    for index in 0..8 {
        let client = db.pool().get().await.expect("connection");
        let fingerprint = format!("fp-race-{}-{index}", Uuid::new_v4());
        handles.push(tokio::spawn(async move {
            client
                .query(
                    "SELECT * FROM tenant_data.finalize_enrollment($1, $2, $3, $4, $5)",
                    &[
                        &enrollment,
                        &tenant,
                        &Uuid::new_v4(),
                        &fingerprint,
                        &"0.1.0".to_string(),
                    ],
                )
                .await
                .expect("finalize query")
                .len()
        }));
    }

    let mut successes = 0;
    for handle in handles {
        successes += handle.await.expect("task");
    }
    assert_eq!(
        successes, 1,
        "exactly one concurrent finalisation may win, saw {successes}"
    );
}

#[tokio::test]
async fn finalization_rejects_wrong_tenant_and_missing_challenge() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let tenant = seed_tenant(&db).await;
    let enrollment = seed_invitation(&db, tenant).await;

    let wrong_tenant_fp = format!("fp-wrong-tenant-{}", Uuid::new_v4());
    assert_eq!(
        finalize(
            &db,
            enrollment,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &wrong_tenant_fp
        )
        .await,
        0,
        "an invitation bound to another tenant must not finalise"
    );

    let client = db.pool().get().await.expect("connection");
    client
        .execute(
            "UPDATE tenant_data.device_enrollment SET challenge = NULL WHERE id = $1",
            &[&enrollment],
        )
        .await
        .expect("clear challenge");

    let no_challenge_fp = format!("fp-no-challenge-{}", Uuid::new_v4());
    assert_eq!(
        finalize(&db, enrollment, tenant, Uuid::new_v4(), &no_challenge_fp).await,
        0,
        "an invitation without a challenge must not finalise"
    );

    let bound: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.device WHERE certificate_fingerprint = ANY($1)",
            &[&vec![wrong_tenant_fp, no_challenge_fp]],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(bound, 0, "a refused finalisation must not bind a device");
}

// ---------------------------------------------------------------- 0005 regressions

/// The defect 0005 fixes: tenant A passing tenant B's device id used to rewrite
/// B's fingerprint, client version and status, and to burn A's invitation.
#[tokio::test]
async fn foreign_device_id_is_never_modified() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (_tenant_b, device_b) =
        seed_tenant_with_device(&db, &format!("fp-b-{}", Uuid::new_v4()), false).await;
    let tenant_a = seed_tenant(&db).await;
    let invitation = seed_invitation(&db, tenant_a).await;

    let attacker = format!("fp-attacker-{}", Uuid::new_v4());
    assert_eq!(
        finalize(&db, invitation, tenant_a, device_b, &attacker).await,
        0,
        "a foreign device_id must not finalise"
    );

    let (fingerprint, version, status) = device_state(&db, device_b).await;
    assert!(
        fingerprint.starts_with("fp-b-"),
        "tenant B's fingerprint was rewritten: {fingerprint}"
    );
    assert_eq!(version, "1.0.0", "tenant B's client version was rewritten");
    assert_eq!(status, "active", "tenant B's status changed");

    assert!(
        !used(&db, invitation).await,
        "a refused call must not consume the invitation"
    );

    let own = format!("fp-a-own-{}", Uuid::new_v4());
    assert_eq!(
        finalize(&db, invitation, tenant_a, Uuid::new_v4(), &own).await,
        1,
        "the invitation must remain usable after a refusal"
    );
}

#[tokio::test]
async fn same_tenant_reactivation_writes_the_device() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) =
        seed_tenant_with_device(&db, &format!("fp-old-{}", Uuid::new_v4()), true).await;
    let invitation = seed_invitation(&db, tenant).await;
    let fresh = format!("fp-new-{}", Uuid::new_v4());

    assert_eq!(
        finalize(&db, invitation, tenant, device, &fresh).await,
        1,
        "reactivation within the same tenant must succeed"
    );

    let (fingerprint, version, status) = device_state(&db, device).await;
    assert_eq!(fingerprint, fresh);
    assert_eq!(version, "0.1.0", "the client version must be updated");
    assert_eq!(
        status, "active",
        "a revoked device must come back as active"
    );
}

/// Two invitations, one certificate: the pre-check plus the unique index must
/// leave exactly one binding, and the loser must not consume its invitation.
#[tokio::test]
async fn concurrent_fingerprint_conflict_has_exactly_one_winner() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let tenant = seed_tenant(&db).await;
    let first = seed_invitation(&db, tenant).await;
    let second = seed_invitation(&db, tenant).await;
    let shared = format!("fp-shared-{}", Uuid::new_v4());

    let mut handles = Vec::new();
    for invitation in [first, second] {
        let client = db.pool().get().await.expect("connection");
        let shared = shared.clone();
        handles.push(tokio::spawn(async move {
            let result = client
                .query(
                    "SELECT * FROM tenant_data.finalize_enrollment($1, $2, $3, $4, $5)",
                    &[
                        &invitation,
                        &tenant,
                        &Uuid::new_v4(),
                        &shared,
                        &"0.1.0".to_string(),
                    ],
                )
                .await;
            match result {
                Ok(rows) => rows.len(),
                // a unique-index race is a refused write, not a successful one
                Err(_) => 0,
            }
        }));
    }

    let mut successes = 0;
    for handle in handles {
        successes += handle.await.expect("task");
    }
    assert_eq!(
        successes, 1,
        "one certificate must bind to exactly one device, saw {successes}"
    );

    let client = db.pool().get().await.expect("connection");
    let bound: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.device WHERE certificate_fingerprint = $1",
            &[&shared],
        )
        .await
        .expect("count bound")
        .get(0);
    assert_eq!(
        bound, 1,
        "the fingerprint must be bound to exactly one device"
    );
}
