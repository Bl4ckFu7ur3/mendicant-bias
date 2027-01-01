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
            "SELECT * FROM tenant_data.finalize_enrollment_with_challenge($1,$2,$3,$4,$5,$6)",
            &[
                &enrollment,
                &tenant,
                &device,
                &fingerprint,
                &"0.1.0".to_string(),
                &"challenge".to_string(),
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
                    "SELECT * FROM tenant_data.finalize_enrollment_with_challenge($1,$2,$3,$4,$5,$6)",
                    &[
                        &enrollment,
                        &tenant,
                        &Uuid::new_v4(),
                        &fingerprint,
                        &"0.1.0".to_string(),
                        &"challenge".to_string(),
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

/// Two invitations race for one certificate. The review asked for more than "one
/// winner": the losing invitation must stay unused, no partial device binding may
/// remain, and a controlled retry with a different certificate must succeed.
#[tokio::test]
async fn concurrent_fingerprint_conflict_leaves_the_loser_usable() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let tenant = seed_tenant(&db).await;
    let first = seed_invitation(&db, tenant).await;
    let second = seed_invitation(&db, tenant).await;
    let shared = format!("fp-shared-{}", Uuid::new_v4());
    let device_first = Uuid::new_v4();
    let device_second = Uuid::new_v4();

    // both attempt the same certificate at the same time
    let mut handles = Vec::new();
    for (invitation, device) in [(first, device_first), (second, device_second)] {
        let client = db.pool().get().await.expect("connection");
        let shared = shared.clone();
        handles.push(tokio::spawn(async move {
            match client
                .query(
                    "SELECT * FROM tenant_data.finalize_enrollment_with_challenge($1,$2,$3,$4,$5,$6)",
                    &[&invitation, &tenant, &device, &shared, &"0.1.0".to_string(), &"challenge".to_string()],
                )
                .await
            {
                Ok(rows) => rows.len(),
                // a unique-constraint loss aborts that transaction entirely; the
                // test treats it as "not the winner"
                Err(_) => 0,
            }
        }));
    }
    let mut successes = 0;
    for handle in handles {
        successes += handle.await.expect("task");
    }
    assert_eq!(successes, 1, "exactly one finalisation may win");

    // exactly one device carries the certificate, and it is one of the two ids
    let client = db.pool().get().await.expect("connection");
    let bound: Vec<Uuid> = client
        .query(
            "SELECT id FROM tenant_data.device WHERE certificate_fingerprint = $1",
            &[&shared],
        )
        .await
        .expect("bound devices")
        .iter()
        .map(|row| row.get("id"))
        .collect();
    assert_eq!(
        bound.len(),
        1,
        "the certificate must be bound to one device"
    );
    assert!(
        bound[0] == device_first || bound[0] == device_second,
        "the bound device must be one of the two racers"
    );

    // the other device must not exist at all - no partial binding
    let loser_device = if bound[0] == device_first {
        device_second
    } else {
        device_first
    };
    let partial: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.device WHERE id = $1",
            &[&loser_device],
        )
        .await
        .expect("count loser")
        .get(0);
    assert_eq!(partial, 0, "the losing attempt must not leave a device row");

    // exactly one invitation is consumed; the other must still be usable
    let used_first = used(&db, first).await;
    let used_second = used(&db, second).await;
    assert_ne!(
        used_first, used_second,
        "exactly one invitation must be consumed (first={used_first}, second={used_second})"
    );

    let loser_invitation = if used_first { second } else { first };
    assert!(
        !used(&db, loser_invitation).await,
        "the losing invitation must remain unused so a retry is possible"
    );

    // controlled retry with a different, valid certificate succeeds
    let retry_certificate = format!("fp-retry-{}", Uuid::new_v4());
    assert_eq!(
        finalize(
            &db,
            loser_invitation,
            tenant,
            Uuid::new_v4(),
            &retry_certificate
        )
        .await,
        1,
        "the losing invitation must work on a retry with another certificate"
    );
}

/// A failed finalisation must put the invitation back - deterministically, not by luck.
///
/// The concurrency test found this in CI and was green locally 5/5: the race only lands in the
/// failure window under the right timing. This test forces the same path without timing. The
/// certificate is already bound to a device in *another tenant*, so the tenant-scoped
/// pre-check cannot see it (RLS) and the insert hits `device_certificate_idx`.
///
/// Migration 0016 caught that error and returned - but in PL/pgSQL an exception block is a
/// subtransaction, so only the insert was rolled back. The `UPDATE ... SET used_at` that had
/// already consumed the invitation survived, and the caller was locked out of its own
/// invitation with no way to retry.
#[tokio::test]
async fn a_lost_race_leaves_the_invitation_usable() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let shared = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let winner = seed_tenant(&db).await;
    let loser = seed_tenant(&db).await;

    // The winner binds the certificate directly - no invitation needed for that.
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.device
                (id, tenant_id, public_key_fingerprint, client_version, certificate_fingerprint,
                 status, public_key)
             VALUES (gen_random_uuid(), $1, $3, '0.1.0', $2, 'active', $3)",
            &[&winner, &shared, &format!("pk-{winner}")],
        )
        .await
        .expect("winner device");

    // The loser gets an invitation, claims it, and tries the same certificate.
    let enrollment = seed_invitation(&db, loser).await;
    let loser_device = Uuid::new_v4();
    let client = db.pool().get().await.expect("connection");

    let finalized = client
        .query(
            "SELECT * FROM tenant_data.finalize_enrollment_with_challenge($1,$2,$3,$4,$5,$6)",
            &[
                &enrollment,
                &loser,
                &loser_device,
                &shared,
                &"0.1.0".to_string(),
                &"challenge".to_string(),
            ],
        )
        .await
        .expect("finalize must not raise");

    assert!(
        finalized.is_empty(),
        "the loser must not get a device - the certificate is already bound"
    );

    // THE point: the invitation is still unused, so a retry is possible.
    let used: bool = client
        .query_one(
            "SELECT used_at IS NOT NULL FROM tenant_data.device_enrollment WHERE id = $1",
            &[&enrollment],
        )
        .await
        .expect("used_at")
        .get(0);
    assert!(
        !used,
        "a failed enrolment must not consume the invitation - the caller has to be able to retry"
    );
}
