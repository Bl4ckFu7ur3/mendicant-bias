//! Device status is re-checked on every resolution, so a revocation takes effect on
//! the next request. This is the property the review asked for in place of a
//! connection registry.

use intelligence_api::db::Database;
use intelligence_api::identity::DeviceIdentity;
use std::path::Path;
use uuid::Uuid;

async fn connect() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL")
        .or_else(|_| std::env::var("MB_TEST_DATABASE_URL"))
        .ok()?;
    Some(Database::connect(&url, 4).expect("connect"))
}

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

async fn seed_device(db: &Database, status: &str) -> (Uuid, String) {
    let tenant = Uuid::new_v4();
    let device = Uuid::new_v4();
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let revoked_at = if status == "revoked" { "now()" } else { "NULL" };
    let client = db.pool().get().await.expect("connection");
    client
        .batch_execute(&format!(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'status-test');
             INSERT INTO tenant_data.device
                (id, tenant_id, public_key_fingerprint, client_version,
                 certificate_fingerprint, status, revoked_at)
             VALUES ('{device}', '{tenant}', 'pk', '0.1.0', '{fingerprint}', '{status}', {revoked_at})"
        ))
        .await
        .expect("seed device");
    (tenant, fingerprint)
}

#[tokio::test]
async fn an_active_device_resolves() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, fingerprint) = seed_device(&db, "active").await;
    let identity = DeviceIdentity::resolve(&db, &fingerprint)
        .await
        .expect("resolve")
        .expect("an active device must resolve");
    assert_eq!(identity.tenant_id, tenant);
}

/// The core revocation property: after the row flips to revoked, the very next
/// resolution fails - there is no cached identity to fall back on.
#[tokio::test]
async fn a_revoked_device_stops_resolving_immediately() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (_tenant, fingerprint) = seed_device(&db, "active").await;
    assert!(
        DeviceIdentity::resolve(&db, &fingerprint)
            .await
            .expect("resolve")
            .is_some(),
        "precondition: the device resolves while active"
    );

    let client = db.pool().get().await.expect("connection");
    client
        .execute(
            "UPDATE tenant_data.device SET status = 'revoked', revoked_at = now()
              WHERE certificate_fingerprint = $1",
            &[&fingerprint],
        )
        .await
        .expect("revoke");

    assert!(
        DeviceIdentity::resolve(&db, &fingerprint)
            .await
            .expect("resolve")
            .is_none(),
        "a revoked device must not resolve on the next request"
    );
}

#[tokio::test]
async fn unknown_and_malformed_fingerprints_resolve_to_nothing() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    for value in [
        "",
        "abc",
        &"z".repeat(64),
        // uppercase is not the stored form
        &"A".repeat(64),
    ] {
        assert!(
            DeviceIdentity::resolve(&db, value)
                .await
                .expect("resolve")
                .is_none(),
            "{value:?} must not resolve"
        );
    }

    let unknown = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    assert!(
        DeviceIdentity::resolve(&db, &unknown)
            .await
            .expect("resolve")
            .is_none(),
        "an unregistered fingerprint must not resolve"
    );
}
