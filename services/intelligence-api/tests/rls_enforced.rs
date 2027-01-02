//! RLS must bind the owner, and the API role must actually be able to work.
//!
//! Two findings from the independent review, both verified here:
//!
//! 1. `relforcerowsecurity` was false on every tenant table, so the owner - and the
//!    owner was a superuser - bypassed every policy. The "RLS as a second layer"
//!    promise was inert in every runnable configuration.
//! 2. The API role lacked grants it needs (`USAGE` on `audit`, `INSERT` on
//!    `research_case`, `case_report`, `case_approval`), so the service could not have
//!    run as anything but the owner.
//!
//! These tests want `MB_API_DATABASE_URL` (the least-privilege login role) and
//! `MB_OWNER_DATABASE_URL` (a superuser, used only to seed fixtures, because seeding
//! needs to create tenants before any tenant context exists).

use intelligence_api::db::Database;
use std::path::Path;
use uuid::Uuid;

fn migration_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

async fn api() -> Option<Database> {
    let url = std::env::var("MB_API_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 4).expect("api connect"))
}

async fn owner() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 4).expect("owner connect"))
}

/// Seed a tenant the only way that makes sense: as a privileged role, because a
/// tenant does not exist yet to provide a context for itself.
async fn seed_tenant(owner_db: &Database) -> Uuid {
    let tenant = Uuid::new_v4();
    owner_db
        .pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'rls-test')",
            &[&tenant],
        )
        .await
        .expect("seed tenant");
    tenant
}

/// The core of the finding: the API role sees nothing without a tenant context, and
/// only its own tenant with one.
#[tokio::test]
async fn the_api_role_is_bound_by_row_level_security() {
    let (Some(api_db), Some(owner_db)) = (api().await, owner().await) else {
        return eprintln!("skipped: MB_API_DATABASE_URL or MB_OWNER_DATABASE_URL not set");
    };
    api_db.migrate(&migration_dir()).await.ok();

    let tenant_a = seed_tenant(&owner_db).await;
    let tenant_b = seed_tenant(&owner_db).await;

    // without a context: nothing, not everything
    let client = api_db.pool().get().await.expect("connection");
    let visible: i64 = client
        .query_one("SELECT count(*) FROM tenant_data.tenant", &[])
        .await
        .expect("count without context")
        .get(0);
    assert_eq!(
        visible, 0,
        "the API role must see no rows without a tenant context"
    );
    drop(client);

    // with a context: exactly one
    let mut client = api_db.pool().get().await.expect("connection");
    let transaction = client.transaction().await.expect("tx");
    transaction
        .execute(
            "SELECT set_config('app.tenant_id', $1, true)",
            &[&tenant_a.to_string()],
        )
        .await
        .expect("set tenant");
    let visible: i64 = transaction
        .query_one("SELECT count(*) FROM tenant_data.tenant", &[])
        .await
        .expect("count with context")
        .get(0);
    transaction.rollback().await.ok();
    assert_eq!(visible, 1, "the API role must see only its own tenant");

    let _ = tenant_b;
}

/// The grants the review found missing. Each of these is a statement the service
/// actually runs; if the grant is absent, the statement fails.
#[tokio::test]
async fn the_api_role_can_write_what_the_service_writes() {
    let (Some(api_db), Some(owner_db)) = (api().await, owner().await) else {
        return eprintln!("skipped: MB_API_DATABASE_URL or MB_OWNER_DATABASE_URL not set");
    };
    api_db.migrate(&migration_dir()).await.ok();

    let tenant = seed_tenant(&owner_db).await;
    let device = Uuid::new_v4();

    // 1. device + consent (intake path)
    api_db
        .insert_tenant_and_device(tenant, device, &format!("fp-{device}"), "0.1.0")
        .await
        .expect("the API role must be able to create a device");
    api_db
        .set_consent(tenant, device, "security_event", true, 1, "admin:test")
        .await
        .expect("the API role must be able to write consent");

    // 2. incident + quarantine, which writes a case, a link and an audit event
    let indicators = serde_json::json!({"hashes": [], "packages": [], "ports": []});
    let (incident, _, _) = api_db
        .insert_incident(
            tenant,
            device,
            "security_event",
            "1.0",
            chrono::Utc::now() - chrono::Duration::minutes(1),
            "rls grant probe",
            &indicators,
            1,
            "client-event-rls-000001",
            "hash-rls",
        )
        .await
        .expect("the API role must be able to store an incident");

    api_db
        .quarantine_incident(tenant, incident)
        .await
        .expect("the API role must be able to quarantine (case + link + audit)");

    // 3. research: read the case list and record an approval (audit schema)
    let cases = api_db
        .list_cases(tenant, None)
        .await
        .expect("the API role must be able to list cases");
    assert_eq!(cases.len(), 1);

    let case_id = cases[0].id;
    api_db
        .transition_case(
            tenant,
            case_id,
            intelligence_api::model::WorkflowState::CuratorReview,
            "admin:test",
        )
        .await
        .expect("the API role must be able to transition a case");
    // Since 0033 an approval needs a registered certificate and takes its role from there, so the
    // test registers one - through the API role, which is the point: the service must be able to
    // do this, and only this.
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    // The certificate is issued by the owner - that is an administrative act, not something the
    // service role does. The approval below is then recorded by the API role, which is what this
    // test is about.
    owner_db
        .pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.admin_certificate
                (fingerprint, tenant_id, role, label, issued_to)
             VALUES ($1, $2, 'curator', 'rls operator', 'rls@example.invalid')",
            &[&fingerprint, &tenant],
        )
        .await
        .expect("the owner must be able to register a certificate");
    api_db
        .record_approval(
            tenant,
            case_id,
            &format!("admin:{}", &fingerprint[..16]),
            "curator",
            intelligence_api::workflow::Decision::Approve,
            "digest-1",
        )
        .await
        .expect("the API role must be able to record an approval");
}

/// The owner is not a superuser any more, so FORCE RLS applies to it as well. This is
/// the property that makes "the service accidentally runs as the owner" survivable.
#[tokio::test]
async fn the_table_owner_is_bound_by_rls_too() {
    let Some(owner_db) = owner().await else {
        return eprintln!("skipped: MB_OWNER_DATABASE_URL not set");
    };
    owner_db.migrate(&migration_dir()).await.ok();

    let client = owner_db.pool().get().await.expect("connection");

    // who owns the tables, and can that role bypass RLS?
    let row = client
        .query_one(
            "SELECT pg_get_userbyid(c.relowner) AS owner, r.rolsuper AS is_super,
                    c.relforcerowsecurity AS forced
               FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
              WHERE c.relname = 'device' AND c.relnamespace = 'tenant_data'::regnamespace",
            &[],
        )
        .await
        .expect("owner info");

    let owner: String = row.get("owner");
    let is_super: bool = row.get("is_super");
    let forced: bool = row.get("forced");

    assert!(
        forced,
        "tenant_data.device must have FORCE ROW LEVEL SECURITY"
    );
    assert!(
        !is_super,
        "the table owner {owner} must not be a superuser, otherwise FORCE RLS is moot"
    );
}
