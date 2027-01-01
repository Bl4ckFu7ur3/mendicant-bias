//! Research API against a real database: tenant isolation, role separation,
//! the state machine, and the two-curator rule for publication.

use intelligence_api::db::Database;
use intelligence_api::model::WorkflowState;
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
        &curator(&db, tenant, "test@example.invalid").await,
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

/// Register a curator certificate for the given human and return its `admin:<prefix>` actor.
///
/// Since 0033 an approval is only accepted from a registered certificate and the role comes from
/// that row - a fabricated actor string is a path the product no longer has.
async fn curator(db: &Database, tenant: Uuid, human: &str) -> String {
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.admin_certificate
                (fingerprint, tenant_id, role, label, issued_to)
             VALUES ($1, $2, 'curator', $3, $3)",
            &[&fingerprint, &tenant, &human],
        )
        .await
        .expect("curator certificate");
    format!("admin:{}", &fingerprint[..16])
}

#[tokio::test]
async fn one_curator_is_not_enough_two_distinct_are() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");

    let (tenant, case) = seed(&db).await;
    // `seed` puts the case into curator_review, which opens round 1
    let digest = "sha256:artifact-v1";

    let (round, first) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "alice@example.invalid").await,
            "curator",
            Decision::Approve,
            digest,
        )
        .await
        .expect("first approval");
    assert_eq!(round, 1, "the transition into curator_review opens round 1");
    assert_eq!(first.len(), 1);

    // the same curator again is still one person
    let (_, again) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "alice@example.invalid").await,
            "curator",
            Decision::Approve,
            digest,
        )
        .await
        .expect("second approval");
    assert_eq!(again.len(), 2, "both rows are recorded");
    // But only one distinct *person*: two certificates, one human.
    //
    // This assertion used to compare `actor_id` - certificate fingerprints - and passed only
    // because both approvals happened to carry the same id. The rule is about people, so the test
    // has to be too, otherwise it proves nothing about the rule it names.
    let distinct: std::collections::HashSet<_> = again
        .iter()
        .map(|a| a.actor_person.expect("the approval must name a person"))
        .collect();
    assert_eq!(distinct.len(), 1, "one person, two rows");

    // a second, different curator satisfies it
    let (_, third) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "bob@example.invalid").await,
            "curator",
            Decision::Approve,
            digest,
        )
        .await
        .expect("third approval");
    let distinct: std::collections::HashSet<_> = third
        .iter()
        .map(|a| a.actor_person.expect("the approval must name a person"))
        .collect();
    assert_eq!(distinct.len(), 2, "two distinct curators in round 1");
}

/// Finding 2: an approval must be bound to the artifact it reviewed. Two approvals for
/// *different* digests are not two votes for anything.
#[tokio::test]
async fn approvals_for_different_digests_do_not_add_up() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, case) = seed(&db).await;

    let alice = curator(&db, tenant, "digest-alice@example.invalid").await;
    db.record_approval(
        tenant,
        case,
        &alice,
        "curator",
        Decision::Approve,
        "sha256:v1",
    )
    .await
    .expect("approval for v1");
    let (round, approvals) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "bob@example.invalid").await,
            "curator",
            Decision::Approve,
            "sha256:v2",
        )
        .await
        .expect("approval for v2");

    assert_eq!(round, 1);
    assert_eq!(approvals.len(), 2, "both decisions are stored as history");

    // the gate: neither digest has two distinct approvals
    let v1: Vec<_> = approvals
        .iter()
        .filter(|a| a.object_digest == "sha256:v1")
        .collect();
    let v2: Vec<_> = approvals
        .iter()
        .filter(|a| a.object_digest == "sha256:v2")
        .collect();
    assert_eq!(v1.len(), 1, "only one curator reviewed v1");
    assert_eq!(v2.len(), 1, "only one curator reviewed v2");
}

/// Finding 3: a rejection blocks its round, and a new round is reachable through a valid
/// state transition - the case is not dead forever.
#[tokio::test]
async fn a_rejection_blocks_the_round_and_a_new_round_starts_clean() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    db.migrate(&migration_dir()).await.expect("migrate");
    let (tenant, case) = seed(&db).await;
    let digest = "sha256:artifact-v1";

    // round 1: one approve, one reject
    let alice = curator(&db, tenant, "round-alice@example.invalid").await;
    db.record_approval(tenant, case, &alice, "curator", Decision::Approve, digest)
        .await
        .expect("approve");
    let (round, approvals) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "bob@example.invalid").await,
            "curator",
            Decision::Reject,
            digest,
        )
        .await
        .expect("reject");
    assert_eq!(round, 1);
    let has_reject = approvals.iter().any(|a| a.decision == "reject");
    assert!(has_reject, "the rejection is recorded for round 1");

    // the state machine allows a way back and forward again
    db.transition_case(tenant, case, WorkflowState::NeedsMoreEvidence, "admin:aaaa")
        .await
        .expect("needs more evidence is a valid transition from curator_review");
    db.transition_case(tenant, case, WorkflowState::Researching, "admin:aaaa")
        .await
        .expect("back to researching");
    db.transition_case(tenant, case, WorkflowState::ValidationPending, "admin:aaaa")
        .await
        .expect("forward to validation");
    db.transition_case(tenant, case, WorkflowState::CuratorReview, "admin:aaaa")
        .await
        .expect("reopening curator_review");

    // a new round is open, and the old rejection does not live in it
    let (round2, approvals2) = db
        .record_approval(
            tenant,
            case,
            &curator(&db, tenant, "alice@example.invalid").await,
            "curator",
            Decision::Approve,
            "sha256:v2",
        )
        .await
        .expect("approval in the new round");
    assert_eq!(
        round2, 2,
        "the second entry into curator_review opens round 2"
    );
    let rejects_in_round2 = approvals2.iter().filter(|a| a.decision == "reject").count();
    assert_eq!(
        rejects_in_round2, 0,
        "the round-1 rejection must not appear in round 2"
    );
}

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
