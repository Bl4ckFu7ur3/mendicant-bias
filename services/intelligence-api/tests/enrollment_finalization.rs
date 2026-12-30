//! Enrollment finalisation must be exactly-once, even under concurrency.
//!
//! The review found that `claim_enrollment()` never set `used_at`, so nothing
//! stopped two requests from completing the same invitation. `finalize_enrollment()`
//! (migration 0004) consumes the invitation inside a single UPDATE, and these tests
//! prove the property rather than assuming it.

use intelligence_api::db::Database;
use std::path::Path;
use uuid::Uuid;

/// Fixtures are created as the schema owner: row level security would reject an
/// insert without a tenant context, and these tests are about the finalisation
/// function, not about RLS (which `tenant_isolation.rs` covers separately).
async fn connect() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL")
        .or_else(|_| std::env::var("MB_TEST_DATABASE_URL"))
        .ok()?;
    Some(Database::connect(&url, 8).expect("connect"))
}

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

/// Create a tenant plus one invitation, returning (tenant, enrollment id).
async fn seed_invitation(database: &Database, secret: &str) -> (Uuid, Uuid) {
    let tenant = Uuid::new_v4();
    let enrollment = Uuid::new_v4();
    let device = Uuid::new_v4();

    let client = database.pool().get().await.expect("connection");
    client
        .batch_execute(&format!(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'enroll-test');
             INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint, client_version)
                 VALUES ('{device}', '{tenant}', 'seed-{device}', '0.1.0');
             INSERT INTO tenant_data.device_enrollment
                 (id, tenant_id, secret_hash, created_by, expires_at, challenge)
                 VALUES ('{enrollment}', '{tenant}', '{secret}', 'test',
                         now() + interval '10 minutes', 'challenge-value');"
        ))
        .await
        .expect("seed");
    (tenant, enrollment)
}

async fn finalize(database: &Database, enrollment: Uuid, tenant: Uuid, fingerprint: &str) -> i64 {
    let client = database.pool().get().await.expect("connection");
    let rows = client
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
        .expect("finalize query");
    rows.len() as i64
}

#[tokio::test]
async fn finalization_succeeds_once() {
    let Some(database) = connect().await else {
        eprintln!("skipped: MB_TEST_DATABASE_URL not set");
        return;
    };
    database.migrate(&migration_dir()).await.expect("migrate");

    let secret = format!("hash-{}", Uuid::new_v4());
    let (tenant, enrollment) = seed_invitation(&database, &secret).await;

    // fingerprint uniqueness is global and survives between test runs, so each run
    // needs its own values - otherwise the second run collides with the first
    let first = format!("fp-first-{}", Uuid::new_v4());
    let second = format!("fp-second-{}", Uuid::new_v4());
    assert_eq!(
        finalize(&database, enrollment, tenant, &first).await,
        1,
        "first finalisation must succeed"
    );
    assert_eq!(
        finalize(&database, enrollment, tenant, &second).await,
        0,
        "a used invitation must not finalise again"
    );
}

#[tokio::test]
async fn concurrent_finalization_allows_exactly_one_winner() {
    let Some(database) = connect().await else {
        eprintln!("skipped: MB_TEST_DATABASE_URL not set");
        return;
    };
    database.migrate(&migration_dir()).await.expect("migrate");

    let secret = format!("hash-race-{}", Uuid::new_v4());
    let (tenant, enrollment) = seed_invitation(&database, &secret).await;

    // eight concurrent finalisations of the same invitation
    let mut handles = Vec::new();
    for index in 0..8 {
        let database = database.pool().get().await.expect("connection");
        let fingerprint = format!("fp-race-{}-{index}", Uuid::new_v4());
        let pool = &database;
        let _ = pool; // keep the client alive for the duration of the query
        handles.push(tokio::spawn(async move {
            let rows = database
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
                .expect("finalize query");
            rows.len()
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
    let Some(database) = connect().await else {
        eprintln!("skipped: MB_TEST_DATABASE_URL not set");
        return;
    };
    database.migrate(&migration_dir()).await.expect("migrate");

    let secret = format!("hash-neg-{}", Uuid::new_v4());
    let (tenant, enrollment) = seed_invitation(&database, &secret).await;

    // wrong tenant
    let wrong_tenant_fp = format!("fp-wrong-tenant-{}", Uuid::new_v4());
    let no_challenge_fp = format!("fp-no-challenge-{}", Uuid::new_v4());
    assert_eq!(
        finalize(&database, enrollment, Uuid::new_v4(), &wrong_tenant_fp).await,
        0,
        "an invitation bound to another tenant must not finalise"
    );

    // no challenge requested
    let client = database.pool().get().await.expect("connection");
    client
        .execute(
            "UPDATE tenant_data.device_enrollment SET challenge = NULL WHERE id = $1",
            &[&enrollment],
        )
        .await
        .expect("clear challenge");

    assert_eq!(
        finalize(&database, enrollment, tenant, &no_challenge_fp).await,
        0,
        "an invitation without a challenge must not finalise"
    );

    // neither attempt may have bound a device; count only this test's fingerprints,
    // because the other tests share the database and insert their own rows
    let count: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.device
             WHERE public_key_fingerprint = ANY($1)",
            &[&vec![wrong_tenant_fp.clone(), no_challenge_fp.clone()]],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(count, 0, "a failed finalisation must not bind a device");
}
