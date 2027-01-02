//! Incident intake against a real database: consent, size, deduplication,
//! quarantine and tenant isolation.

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

/// Tenant with one active device and a consent row of the given version.
async fn seed(db: &Database, consent: Option<(bool, i32)>) -> (Uuid, Uuid) {
    let tenant = Uuid::new_v4();
    let device = Uuid::new_v4();
    let client = db.pool().get().await.expect("connection");
    // FORCE ROW LEVEL SECURITY binds the owner too, so even a fixture needs a tenant
    // context before it may write. The tenant row is its own context.
    client
        .batch_execute(&format!(
            "SELECT set_config('app.tenant_id', '{tenant}', false);
             INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'intake');
             INSERT INTO tenant_data.device
                (id, tenant_id, public_key_fingerprint, client_version, status)
             VALUES ('{device}', '{tenant}', 'pk-{device}', '0.1.0', 'active');"
        ))
        .await
        .expect("seed");

    if let Some((enabled, version)) = consent {
        // Consent documents are global (they carry no tenant), so another test may have
        // published a newer text than the caller asked for. A consent that names an older
        // version is *stale by design* since migration 0014 - so the fixture uses at least
        // the newest published version instead of a hard-coded number.
        let latest: i32 = client
            .query_one(
                "SELECT COALESCE(max(version), 0) FROM tenant_data.consent_document
                  WHERE category = 'security_event'",
                &[],
            )
            .await
            .expect("latest consent version")
            .get(0);
        let version = version.max(latest);
        client
            .execute(
                "INSERT INTO tenant_data.consent
                    (tenant_id, device_id, category, enabled, version, set_by)
                 VALUES ($1, $2, 'security_event', $3, $4, 'test')",
                &[&tenant, &device, &enabled, &version],
            )
            .await
            .expect("consent");
    }
    (tenant, device)
}

#[tokio::test]
async fn consent_is_required_and_version_checked() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant_without, _) = seed(&db, None).await;
    let (tenant_disabled, _) = seed(&db, Some((false, 1))).await;
    let (tenant_enabled, _) = seed(&db, Some((true, 3))).await;

    // no consent row at all
    assert_eq!(
        active_version(&db, tenant_without, "security_event").await,
        None
    );
    // consent exists but is disabled
    assert_eq!(
        active_version(&db, tenant_disabled, "security_event").await,
        None
    );
    // active consent, version 3
    assert_eq!(
        active_version(&db, tenant_enabled, "security_event").await,
        Some(3)
    );
}

async fn active_version(db: &Database, tenant: Uuid, category: &str) -> Option<i32> {
    let client = db.pool().get().await.expect("connection");
    let row = client
        .query_opt(
            "SELECT id FROM tenant_data.device WHERE tenant_id = $1 LIMIT 1",
            &[&tenant],
        )
        .await
        .expect("device");
    let device: Uuid = row.expect("device").get("id");
    db.active_consent_version(tenant, device, category)
        .await
        .expect("consent lookup")
}

#[tokio::test]
async fn a_revoked_consent_stops_accepting_submissions() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed(&db, Some((true, 1))).await;
    // The version number is not asserted: consent documents are global, so another test may
    // have published a newer text and the fixture follows it. What matters is that consent is
    // active before the revocation and gone after it.
    assert!(
        db.active_consent_version(tenant, device, "security_event")
            .await
            .expect("lookup")
            .is_some(),
        "consent must be active before the revocation"
    );

    let client = db.pool().get().await.expect("connection");
    client
        .execute(
            "UPDATE tenant_data.consent SET enabled = false, revoked_at = now()
              WHERE tenant_id = $1 AND device_id = $2",
            &[&tenant, &device],
        )
        .await
        .expect("revoke consent");

    assert_eq!(
        db.active_consent_version(tenant, device, "security_event")
            .await
            .expect("lookup"),
        None,
        "a revoked consent must stop resolving"
    );
}

#[tokio::test]
async fn the_same_client_event_is_stored_once() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed(&db, Some((true, 1))).await;
    let indicators = serde_json::json!({"hashes": [], "packages": [], "ports": [4444]});
    let now = chrono::Utc::now() - chrono::Duration::minutes(1);
    let client_event_id = "client-event-dedupe-01";

    let first = db
        .insert_incident(
            tenant,
            device,
            "security_event",
            "1.0",
            now,
            "listener on 4444",
            &indicators,
            1,
            client_event_id,
            "hash-1",
        )
        .await
        .expect("first insert");
    assert!(!first.2, "the first insert is not a duplicate");

    let second = db
        .insert_incident(
            tenant,
            device,
            "security_event",
            "1.0",
            now,
            "listener on 4444",
            &indicators,
            1,
            client_event_id,
            "hash-1",
        )
        .await
        .expect("second insert");
    assert!(
        second.2,
        "the second insert must be reported as a duplicate"
    );
    assert_eq!(first.0, second.0, "both must refer to the same report");

    let client = db.pool().get().await.expect("connection");
    let count: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.incident_report
              WHERE tenant_id = $1 AND client_event_id = $2",
            &[&tenant, &client_event_id],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(count, 1, "exactly one row must exist");
}

#[tokio::test]
async fn quarantine_creates_a_case_and_an_audit_event() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, device) = seed(&db, Some((true, 1))).await;
    let indicators = serde_json::json!({"hashes": [], "packages": [], "ports": []});
    let (incident, _, _) = db
        .insert_incident(
            tenant,
            device,
            "security_event",
            "1.0",
            chrono::Utc::now() - chrono::Duration::minutes(1),
            "quarantine probe",
            &indicators,
            1,
            "client-event-quarantine-01",
            "hash-q",
        )
        .await
        .expect("insert");

    let case_id = db
        .quarantine_incident(tenant, incident)
        .await
        .expect("quarantine");
    assert_ne!(case_id, uuid::Uuid::nil());

    let client = db.pool().get().await.expect("connection");
    let linked: i64 = client
        .query_one(
            "SELECT count(*) FROM tenant_data.case_report WHERE case_id = $1 AND report_id = $2",
            &[&case_id, &incident],
        )
        .await
        .expect("link")
        .get(0);
    assert_eq!(linked, 1, "the report must be linked to the case");

    let audited: i64 = client
        .query_one(
            "SELECT count(*) FROM audit.audit_event
              WHERE object_id = $1 AND action = 'incident.quarantined'",
            &[&incident],
        )
        .await
        .expect("audit")
        .get(0);
    assert_eq!(audited, 1, "the quarantine must leave an audit event");

    let state: String = client
        .query_one(
            "SELECT state FROM tenant_data.research_case WHERE id = $1",
            &[&case_id],
        )
        .await
        .expect("case")
        .get("state");
    assert_eq!(state, "quarantined");
}

/// A device of tenant A must not be able to file a report into tenant B.
///
/// Checked through the composite foreign key rather than through RLS: this test
/// connects as the schema owner, which bypasses RLS, so an RLS assertion here would
/// pass for the wrong reason. The RLS view is covered by `tenant_isolation.rs`,
/// which runs as the non-superuser role.
#[tokio::test]
async fn a_report_cannot_be_filed_into_another_tenant() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant_a, device_a) = seed(&db, Some((true, 1))).await;
    let (tenant_b, _device_b) = seed(&db, Some((true, 1))).await;

    let indicators = serde_json::json!({"hashes": [], "packages": [], "ports": []});

    // tenant A's report lands under tenant A
    let (incident, _, _) = db
        .insert_incident(
            tenant_a,
            device_a,
            "security_event",
            "1.0",
            chrono::Utc::now() - chrono::Duration::minutes(1),
            "tenant a report",
            &indicators,
            1,
            "client-event-tenant-a-01",
            "hash-a",
        )
        .await
        .expect("insert A");

    // tenant B claiming tenant A's device must fail on the composite FK
    let forged = db
        .insert_incident(
            tenant_b,
            device_a,
            "security_event",
            "1.0",
            chrono::Utc::now() - chrono::Duration::minutes(1),
            "forged report",
            &indicators,
            1,
            "client-event-forged-0001",
            "hash-forged",
        )
        .await;
    assert!(
        forged.is_err(),
        "a report claiming another tenant's device must be rejected by the database"
    );

    // and A's report carries A's tenant, not B's
    let client = db.pool().get().await.expect("connection");
    let owner: uuid::Uuid = client
        .query_one(
            "SELECT tenant_id FROM tenant_data.incident_report WHERE id = $1",
            &[&incident],
        )
        .await
        .expect("owner")
        .get("tenant_id");
    assert_eq!(owner, tenant_a);
}

// ---------------------------------------------------------------- HTTP boundary

use axum::body::Body;
use axum::http::{Request, StatusCode};
use intelligence_api::http::{device_router, AppState, ClientFingerprint};
use std::sync::Arc;
use tower::ServiceExt;

/// A body of exactly `size` bytes that is valid JSON: the filler is trailing
/// whitespace inside the object, which JSON permits.
/// A body of exactly `size` bytes. `consent_version` is a parameter because consent
/// documents are global: another test may have published a newer text, and this fixture has
/// to name the version that is current, not a hard-coded 1.
fn body_of_size(size: usize, summary: &str, consent_version: i32) -> Vec<u8> {
    let base = format!(
        r#"{{"schema_version":"1.0","consent_version":{},"category":"security_event","occurred_at":"2026-12-30T12:00:00Z","summary":"{}","client_event_id":"client-event-limit-0001","indicators":{{"hashes":[],"packages":[],"ports":[]}}}}"#,
        consent_version, summary
    );
    let mut body = base.into_bytes();
    if body.len() < size {
        let padding = size - body.len();
        // insert the filler before the closing brace
        let close = body.pop().expect("closing brace");
        body.extend(std::iter::repeat_n(b' ', padding));
        body.push(close);
    }
    body
}

async fn router_with_device(db: &Database) -> (axum::Router, String, i32) {
    let (tenant, device) = seed(db, Some((true, 1))).await;
    let fingerprint = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "UPDATE tenant_data.device SET certificate_fingerprint = $1 WHERE id = $2",
            &[&fingerprint, &device],
        )
        .await
        .expect("fingerprint");
    let state = Arc::new(AppState::new(db.clone()));
    let _ = tenant;
    // the consent version the fixture actually used - see `seed`
    let version: i32 = db
        .pool()
        .get()
        .await
        .expect("connection")
        .query_one(
            "SELECT COALESCE(max(version), 0) FROM tenant_data.consent_document
              WHERE category = 'security_event'",
            &[],
        )
        .await
        .expect("version")
        .get(0);
    (device_router(state), fingerprint, version)
}

fn request_with(fingerprint: &str, body: Vec<u8>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/incidents")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("request");
    request
        .extensions_mut()
        .insert(ClientFingerprint(fingerprint.to_string()));
    request
}

/// 64 KiB is accepted, 64 KiB + 1 is refused with 413 - and the refusal happens
/// before the JSON parser sees the body (the oversized body is not valid JSON, yet
/// the answer is 413, not 400).
#[tokio::test]
async fn the_body_limit_is_enforced_before_parsing() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (router, fingerprint, version) = router_with_device(&db).await;

    // exactly at the limit
    let at_limit = body_of_size(65_536, "at the limit", version);
    assert_eq!(at_limit.len(), 65_536);
    let response = router
        .clone()
        .oneshot(request_with(&fingerprint, at_limit))
        .await
        .expect("response");
    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "a body of exactly 64 KiB must be accepted"
    );

    // one byte over, and deliberately not valid JSON: a 400 would mean the parser
    // ran first, which is exactly what the contract forbids
    let over = vec![b'x'; 65_537];
    let response = router
        .oneshot(request_with(&fingerprint, over))
        .await
        .expect("response");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "an oversized body must be refused with 413"
    );
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert_eq!(content_type, "application/problem+json");
}
