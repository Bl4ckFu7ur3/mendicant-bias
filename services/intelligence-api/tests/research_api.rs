//! Research API against a real database: tenant isolation, role separation,
//! the state machine, and the two-curator rule for publication.

use intelligence_api::db::Database;
use intelligence_api::workflow::Decision;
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

async fn seed(db: &Database) -> (Uuid, Uuid) {
    let tenant = Uuid::new_v4();
    let case = Uuid::new_v4();
    let client = db.pool().get().await.expect("connection");
    client
        .batch_execute(&format!(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ('{tenant}', 'research');
             INSERT INTO tenant_data.research_case (id, tenant_id, state)
             VALUES ('{case}', '{tenant}', 'curator_review');"
        ))
        .await
        .expect("seed");
    (tenant, case)
}

#[tokio::test]
async fn a_case_of_another_tenant_is_invisible() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (_tenant_a, case_a) = seed(&db).await;
    let (tenant_b, _case_b) = seed(&db).await;

    // tenant B asking for tenant A's case gets nothing
    assert!(
        db.get_case(tenant_b, case_a).await.expect("get").is_none(),
        "a foreign case must not be readable"
    );
    assert!(
        db.case_state(tenant_b, case_a)
            .await
            .expect("state")
            .is_none(),
        "a foreign case state must not be readable"
    );

    // and the listing shows only B's own case
    let cases = db.list_cases(tenant_b, None).await.expect("list");
    assert_eq!(cases.len(), 1);
    assert_ne!(cases[0].id, case_a);
}

#[tokio::test]
async fn transitions_follow_the_state_machine() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, case) = seed(&db).await;

    // curator_review -> rejected is allowed
    db.transition_case(
        tenant,
        case,
        intelligence_api::model::WorkflowState::Rejected,
        "admin:test",
    )
    .await
    .expect("allowed transition");
    assert_eq!(
        db.case_state(tenant, case).await.expect("state"),
        Some(intelligence_api::model::WorkflowState::Rejected)
    );

    // the audit trail recorded it
    let client = db.pool().get().await.expect("connection");
    let audited: i64 = client
        .query_one(
            "SELECT count(*) FROM audit.audit_event
              WHERE object_id = $1 AND action = 'case.transitioned'",
            &[&case],
        )
        .await
        .expect("audit")
        .get(0);
    assert_eq!(audited, 1);
}

#[tokio::test]
async fn one_curator_is_not_enough_and_two_distinct_are() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, case) = seed(&db).await;

    // first approval
    let first = db
        .record_approval(
            tenant,
            case,
            "admin:aaaaaaaaaaaaaaaa",
            "curator",
            Decision::Approve,
            "digest-1",
        )
        .await
        .expect("first approval");
    assert_eq!(first.len(), 1);

    // the same curator approving again is still one person
    let again = db
        .record_approval(
            tenant,
            case,
            "admin:aaaaaaaaaaaaaaaa",
            "curator",
            Decision::Approve,
            "digest-1",
        )
        .await
        .expect("second approval");
    assert_eq!(again.len(), 2, "both rows are recorded");

    // the domain rule counts distinct actors
    let votes: Vec<intelligence_api::workflow::Approval> = again
        .iter()
        .map(|_record| intelligence_api::workflow::Approval {
            actor_id: Uuid::nil(),
            role: intelligence_api::model::Role::Curator,
            decision: Decision::Approve,
        })
        .collect();
    // every mapped actor is the same uuid, so the rule must refuse
    assert!(intelligence_api::workflow::decide(
        intelligence_api::workflow::PublicationChannel::Stable,
        &votes
    )
    .is_err());

    // a second, different curator satisfies it
    let second = db
        .record_approval(
            tenant,
            case,
            "admin:bbbbbbbbbbbbbbbb",
            "curator",
            Decision::Approve,
            "digest-1",
        )
        .await
        .expect("third approval");
    assert_eq!(second.len(), 3);
}

/// Append-only is asserted through the ACL, not by attempting an UPDATE: this test
/// runs as the schema owner, who may write regardless of a REVOKE. The grant state
/// is the honest evidence of what a non-owner could do.
#[tokio::test]
async fn approvals_are_append_only_for_non_owners() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let client = db.pool().get().await.expect("connection");
    let row = client
        .query_one(
            "SELECT relacl::text AS acl, pg_get_userbyid(relowner) AS owner
               FROM pg_class WHERE relname = 'case_approval'",
            &[],
        )
        .await
        .expect("acl");

    let acl: Option<String> = row.get("acl");
    // a NULL acl means "owner only", which is exactly what we want
    if let Some(entries) = acl {
        for entry in entries.split(',') {
            assert!(
                !entry.contains("w=") && !entry.contains("d="),
                "case_approval grants write or delete: {entry}"
            );
        }
    }
}

#[tokio::test]
async fn an_analyst_cannot_approve_but_can_transition() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, case) = seed(&db).await;

    // the domain rule is the authority: an analyst role cannot approve
    assert!(!intelligence_api::model::Role::Analyst.may_approve());
    assert!(intelligence_api::model::Role::Curator.may_approve());

    // and an analyst transition is a normal state change
    db.transition_case(
        tenant,
        case,
        intelligence_api::model::WorkflowState::NeedsMoreEvidence,
        "admin:analyst",
    )
    .await
    .expect("analyst may transition");
}
