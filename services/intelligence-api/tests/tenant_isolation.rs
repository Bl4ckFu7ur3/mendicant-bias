//! Tenant isolation against a real PostgreSQL instance.
//!
//! Runs only when `MB_TEST_DATABASE_URL` is set, because not every machine has a
//! database. CI always sets it.
//!
//! The tests connect as the **non-superuser** role `mb_probe`: a superuser
//! bypasses row level security, which would let these tests pass without proving
//! anything.

use intelligence_api::db::Database;
use std::path::Path;
use uuid::Uuid;

/// Connection with migration rights (a schema owner). Only used for
/// `migrate()` and `information_schema` inspection.
async fn connect_owner() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 2).expect("owner connect"))
}

/// Connection as the non-superuser role `mb_probe`, so row level security is
/// actually enforced. Used for every isolation assertion.
async fn connect_probe() -> Option<Database> {
    let url = std::env::var("MB_TEST_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 4).expect("probe connect"))
}

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

#[tokio::test]
async fn tenant_sees_only_its_own_devices() {
    let Some(database) = connect_probe().await else {
        eprintln!("skipped: MB_TEST_DATABASE_URL not set");
        return;
    };
    // The schema is created by the owner connection before the tests run; a
    // probe role must not be able to migrate, which is itself a property worth
    // keeping.

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    database
        .insert_tenant_and_device(
            tenant_a,
            Uuid::new_v4(),
            &format!("fp-a-{tenant_a}"),
            "0.1.0",
        )
        .await
        .expect("seed A");
    database
        .insert_tenant_and_device(
            tenant_b,
            Uuid::new_v4(),
            &format!("fp-b-{tenant_b}"),
            "0.1.0",
        )
        .await
        .expect("seed B");

    let visible_a = database.list_devices(tenant_a).await.expect("list A");
    assert!(!visible_a.is_empty());
    assert!(
        visible_a.iter().all(|device| device.tenant_id == tenant_a),
        "tenant A saw a foreign device"
    );

    let visible_b = database.list_devices(tenant_b).await.expect("list B");
    assert!(!visible_b.is_empty());
    assert!(visible_b.iter().all(|device| device.tenant_id == tenant_b));
}

#[tokio::test]
async fn unrelated_tenant_context_sees_nothing() {
    let Some(database) = connect_probe().await else {
        eprintln!("skipped: MB_TEST_DATABASE_URL not set");
        return;
    };
    let stranger = Uuid::new_v4();
    let count = database.count_devices(stranger).await.expect("count");
    assert_eq!(count, 0, "an unrelated tenant context must see no devices");
}

#[tokio::test]
async fn public_feed_has_no_tenant_or_device_columns() {
    let Some(database) = connect_owner().await else {
        eprintln!("skipped: MB_OWNER_DATABASE_URL not set");
        return;
    };
    let columns = database
        .table_columns("public_intel", "intelligence_record")
        .await
        .expect("columns");
    assert!(columns.contains(&"id".to_string()));
    assert!(
        !columns.contains(&"tenant_id".to_string()),
        "public feed must not carry a tenant column: {columns:?}"
    );
    assert!(
        !columns.contains(&"device_id".to_string()),
        "public feed must not carry a device column: {columns:?}"
    );
}

#[tokio::test]
async fn migration_is_idempotent() {
    let Some(database) = connect_owner().await else {
        eprintln!("skipped: MB_OWNER_DATABASE_URL not set");
        return;
    };
    database.migrate(&migration_dir()).await.expect("first run");
    let second = database
        .migrate(&migration_dir())
        .await
        .expect("second run");
    assert!(
        second.is_empty(),
        "second run must apply nothing: {second:?}"
    );
}
