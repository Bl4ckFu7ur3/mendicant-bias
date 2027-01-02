//! Consent API against a real database: history, audit, role separation, tenant
//! isolation and version behaviour.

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

/// Publish a consent document. Granting a version requires that the text exists: the
/// agreement is bound to the digest of the wording, not to a number.
async fn publish(db: &Database, tenant: uuid::Uuid, category: &str, version: i32) {
    let mut client = db.pool().get().await.expect("connection");
    let transaction = client.transaction().await.expect("transaction");
    transaction
        .execute(
            "SELECT set_config('app.tenant_id', $1, true)",
            &[&tenant.to_string()],
        )
        .await
        .expect("context");
    transaction
        .execute(
            "INSERT INTO tenant_data.consent_document (category, version, text_digest, source)
             VALUES ($1, $2, encode(sha256(convert_to($3, 'UTF8')), 'hex'), $4)
             ON CONFLICT (category, version) DO NOTHING",
            &[
                &category,
                &version,
                &format!("published text for {category} v{version}"),
                &format!("test:{category}:{version}"),
            ],
        )
        .await
        .expect("publish");
    transaction.commit().await.expect("commit");
}

async fn seed_tenant_with_device(db: &Database) -> (Uuid, Uuid) {
    let tenant = Uuid::new_v4();
    let device = Uuid::new_v4();
    let client = db.pool().get().await.expect("connection");
    client
        .batch_execute(&format!(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'consent-api');
             INSERT INTO tenant_data.device
                (id, tenant_id, public_key_fingerprint, client_version, status)
             VALUES ('{device}', '{tenant}', 'pk-{device}', '0.1.0', 'active');"
        ))
        .await
        .expect("seed");
    (tenant, device)
}

async fn register_admin(db: &Database, tenant: Uuid, role: &str) -> String {
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.admin_certificate (fingerprint, tenant_id, role, label)
             VALUES ($1, $2, $3, 'test operator')",
            &[&fingerprint, &tenant, &role],
        )
        .await
        .expect("admin certificate");
    fingerprint
}

#[tokio::test]
async fn granting_consent_writes_history_and_audit() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed_tenant_with_device(&db).await;

    let state = db
        .set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("grant");
    assert!(state.enabled);
    assert_eq!(state.version, 1);

    // revoke it
    publish(&db, tenant, "security_event", 2).await;
    let state = db
        .set_consent(tenant, device, "security_event", false, 2, "admin:test")
        .await
        .expect("revoke");
    assert!(!state.enabled);
    assert_eq!(state.version, 2);

    let client = db.pool().get().await.expect("connection");

    // append-only history: both versions are present, newest first
    let versions: Vec<i32> = client
        .query(
            "SELECT version FROM tenant_data.consent_history
              WHERE tenant_id = $1 AND device_id = $2 AND category = 'security_event'
              ORDER BY version",
            &[&tenant, &device],
        )
        .await
        .expect("history")
        .iter()
        .map(|row| row.get("version"))
        .collect();
    assert_eq!(versions, vec![1, 2], "both versions must be recorded");
    // No cleanup: consent documents are immutable since migration 0020 (trigger + revoked
    // grants), and that is the point. Tests that follow use the newest published version
    // instead of a hard-coded number.

    // audit: one event per change, with the actor
    let actions: Vec<String> = client
        .query(
            "SELECT action FROM audit.audit_event
              WHERE tenant_id = $1 AND object_id = $2 AND object_type = 'consent'
              ORDER BY occurred_at",
            &[&tenant, &device],
        )
        .await
        .expect("audit")
        .iter()
        .map(|row| row.get("action"))
        .collect();
    assert_eq!(
        actions,
        vec!["consent.granted".to_string(), "consent.revoked".to_string()],
        "each change must be audited"
    );
}

#[tokio::test]
async fn a_revoked_consent_stops_the_intake() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed_tenant_with_device(&db).await;
    db.set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("grant");
    assert_eq!(
        db.active_consent_version(tenant, device, "security_event")
            .await
            .expect("lookup"),
        Some(1)
    );

    publish(&db, tenant, "security_event", 2).await;
    db.set_consent(tenant, device, "security_event", false, 2, "admin:test")
        .await
        .expect("revoke");
    assert_eq!(
        db.active_consent_version(tenant, device, "security_event")
            .await
            .expect("lookup"),
        None,
        "after a revocation the intake path must see no consent"
    );
}

#[tokio::test]
async fn a_device_of_another_tenant_cannot_be_given_consent() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant_a, _device_a) = seed_tenant_with_device(&db).await;
    let (_tenant_b, device_b) = seed_tenant_with_device(&db).await;

    let result = db
        .set_consent(tenant_a, device_b, "security_event", true, 1, "admin:test")
        .await;
    assert!(
        result.is_err(),
        "setting consent for another tenant's device must fail"
    );

    // and nothing was written
    let client = db.pool().get().await.expect("connection");
    let rows: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.consent WHERE device_id = $1",
            &[&device_b],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn only_registered_admin_certificates_resolve() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, _device) = seed_tenant_with_device(&db).await;
    let admin = register_admin(&db, tenant, "consent_admin").await;

    let resolved = db.resolve_admin(&admin).await.expect("resolve");
    let (resolved_tenant, role) = resolved.expect("a registered admin must resolve");
    assert_eq!(resolved_tenant, tenant);
    assert_eq!(role, "consent_admin");

    // unknown fingerprint
    let unknown = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    assert!(db.resolve_admin(&unknown).await.expect("resolve").is_none());

    // malformed values never reach the lookup
    for value in ["", "abc", &"Z".repeat(64)] {
        assert!(db.resolve_admin(value).await.expect("resolve").is_none());
    }

    // a revoked admin certificate stops resolving
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "UPDATE tenant_data.admin_certificate SET revoked_at = now() WHERE fingerprint = $1",
            &[&admin],
        )
        .await
        .expect("revoke");
    assert!(db.resolve_admin(&admin).await.expect("resolve").is_none());
}

#[tokio::test]
async fn a_device_certificate_is_not_an_admin_certificate() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed_tenant_with_device(&db).await;
    let device_fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "UPDATE tenant_data.device SET certificate_fingerprint = $1 WHERE id = $2",
            &[&device_fingerprint, &device],
        )
        .await
        .expect("device fingerprint");

    // the device resolves as a device ...
    assert!(db
        .active_consent_version(tenant, device, "security_event")
        .await
        .is_ok());
    // ... but not as an operator
    assert!(
        db.resolve_admin(&device_fingerprint)
            .await
            .expect("resolve")
            .is_none(),
        "a device certificate must never resolve as an admin"
    );
}

/// The rule this migration exists for: a version that is not published cannot be granted.
/// Without it, "consent version 7" would mean nothing in particular.
#[tokio::test]
async fn granting_an_unpublished_version_is_refused() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, device) = seed_tenant_with_device(&db).await;

    let result = db
        .set_consent(tenant, device, "security_event", true, 9_999, "admin:test")
        .await;
    assert!(
        result.is_err(),
        "a version that names no published text must be refused, got {result:?}"
    );

    // and version 1, which is published, works
    let ok = db
        .set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("version 1 is published");
    assert_eq!(ok.version, 1);
    assert!(
        ok.document_digest.is_some(),
        "the accepted consent must carry the hash of the text it agreed to"
    );
}

/// Consent is written through `set_consent` and by nothing else.
///
/// Review finding M-8: the service roles held INSERT and UPDATE on `tenant_data.consent`, so a
/// caller could write a consent row directly - no version monotonicity, no published-text check,
/// no audit event. Migration 0027 revokes those grants and makes `set_consent` SECURITY DEFINER,
/// so the only way in is the function that enforces all three.
#[tokio::test]
async fn consent_cannot_be_written_directly() {
    // Deliberately not `connect()`: that helper prefers MB_OWNER_DATABASE_URL, so the test would
    // run as a superuser and the revocation would be invisible. The finding is about what the
    // *service role* may do.
    let Some(api_url) = std::env::var("MB_API_DATABASE_URL").ok() else {
        return eprintln!("skipped: MB_API_DATABASE_URL not set");
    };
    let Some(admin) = connect().await else {
        return eprintln!("skipped: no database");
    };
    admin.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, device) = seed_tenant_with_device(&admin).await;

    let api = Database::connect(&api_url, 2).expect("api connection");
    let client = api.pool().get().await.expect("connection");
    let insert = client
        .execute(
            "INSERT INTO tenant_data.consent
                (tenant_id, device_id, category, enabled, version, set_by)
             VALUES ($1, $2, 'security_event', true, 1, 'sneaky')",
            &[&tenant, &device],
        )
        .await;
    assert!(
        insert.is_err(),
        "a direct consent insert must be refused - set_consent is the only write path"
    );

    // And the function still works, which is what makes the revocation safe.
    let via_function = api
        .set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("set_consent must still work as SECURITY DEFINER");
    assert_eq!(via_function.version, 1);
}
