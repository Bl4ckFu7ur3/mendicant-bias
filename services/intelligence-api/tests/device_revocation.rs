//! Device revocation: the operator action, and the effect it has on the very next
//! request.

use intelligence_api::db::Database;
use intelligence_api::identity::DeviceIdentity;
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

/// An active device with a registered certificate fingerprint.
async fn seed(db: &Database) -> (Uuid, Uuid, String) {
    let tenant = Uuid::new_v4();
    let device = Uuid::new_v4();
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let client = db.pool().get().await.expect("connection");
    client
        .batch_execute(&format!(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'revocation');
             INSERT INTO tenant_data.device
                (id, tenant_id, public_key_fingerprint, client_version,
                 certificate_fingerprint, status)
             VALUES ('{device}', '{tenant}', 'pk', '0.1.0', '{fingerprint}', 'active');"
        ))
        .await
        .expect("seed");
    (tenant, device, fingerprint)
}

#[tokio::test]
async fn revocation_takes_effect_on_the_next_request() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, device, fingerprint) = seed(&db).await;

    // precondition: the device resolves
    assert!(
        DeviceIdentity::resolve(&db, &fingerprint)
            .await
            .expect("resolve")
            .is_some(),
        "precondition: an active device must resolve"
    );

    let already = db
        .revoke_device(tenant, device, "admin:aaaa", "lost laptop")
        .await
        .expect("revoke")
        .expect("device belongs to this tenant");
    assert!(!already, "the first revocation is not a repeat");

    // the very next resolution fails - no caching, no grace period
    assert!(
        DeviceIdentity::resolve(&db, &fingerprint)
            .await
            .expect("resolve")
            .is_none(),
        "a revoked device must not resolve on the next request"
    );
}

#[tokio::test]
async fn revocation_is_idempotent_and_audited() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, device, _fingerprint) = seed(&db).await;

    let first = db
        .revoke_device(tenant, device, "admin:aaaa", "first reason")
        .await
        .expect("revoke")
        .unwrap();
    assert!(!first);

    let second = db
        .revoke_device(tenant, device, "admin:bbbb", "second call")
        .await
        .expect("revoke")
        .unwrap();
    assert!(second, "a second call must report that it changed nothing");

    // both attempts are recorded: "someone tried this again" is worth knowing
    let client = db.pool().get().await.expect("connection");
    let events: i64 = client
        .query_one(
            "SELECT count(*) FROM audit.audit_event
              WHERE object_id = $1 AND action = 'device.revoked'",
            &[&device],
        )
        .await
        .expect("audit")
        .get(0);
    assert_eq!(events, 2, "each call must leave an audit event");

    // the reason is preserved
    let reason: String = client
        .query_one(
            "SELECT detail->>'reason' AS reason FROM audit.audit_event
              WHERE object_id = $1 ORDER BY occurred_at LIMIT 1",
            &[&device],
        )
        .await
        .expect("reason")
        .get("reason");
    assert_eq!(reason, "first reason");
}

/// An operator of tenant A must not be able to revoke a device of tenant B, and must
/// not learn that it exists.
#[tokio::test]
async fn a_foreign_device_is_not_revocable() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant_a, _device_a, _) = seed(&db).await;
    let (_tenant_b, device_b, fingerprint_b) = seed(&db).await;

    let result = db
        .revoke_device(tenant_a, device_b, "admin:aaaa", "cross tenant")
        .await
        .expect("revoke call must not error");
    assert!(result.is_none(), "a foreign device must resolve to nothing");

    // and it is still active
    assert!(
        DeviceIdentity::resolve(&db, &fingerprint_b)
            .await
            .expect("resolve")
            .is_some(),
        "the foreign device must still be active"
    );
}

/// Revocation must not destroy history: what the device did stays reviewable.
#[tokio::test]
async fn revocation_keeps_reports_and_consent() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, device, _fingerprint) = seed(&db).await;

    db.set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("consent");
    let indicators = serde_json::json!({"hashes": [], "packages": [], "ports": []});
    db.insert_incident(
        tenant,
        device,
        "security_event",
        "1.0",
        chrono::Utc::now() - chrono::Duration::minutes(1),
        "before the revocation",
        &indicators,
        1,
        "client-event-revocation-01",
        "hash-revocation",
    )
    .await
    .expect("incident");

    db.revoke_device(tenant, device, "admin:aaaa", "decommissioned")
        .await
        .expect("revoke");

    let client = db.pool().get().await.expect("connection");
    let reports: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.incident_report WHERE device_id = $1",
            &[&device],
        )
        .await
        .expect("reports")
        .get(0);
    assert_eq!(reports, 1, "reports must outlive the device");

    let consents: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.consent WHERE device_id = $1",
            &[&device],
        )
        .await
        .expect("consent")
        .get(0);
    assert_eq!(consents, 1, "consent history must outlive the device");
}
