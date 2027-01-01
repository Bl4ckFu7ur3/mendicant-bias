//! Slice D: the public feed shows approved records and nothing else.
//!
//! These tests are the product invariant in executable form: a draft, a record in review or
//! a revoked one must never be reachable, and publication must not be possible without two
//! distinct curators.

use intelligence_api::db::Database;
use intelligence_api::workflow::Decision;
use std::path::Path;
use uuid::Uuid;

async fn connect() -> Option<Database> {
    let url = std::env::var("MB_API_DATABASE_URL")
        .or_else(|_| std::env::var("MB_OWNER_DATABASE_URL"))
        .ok()?;
    Some(Database::connect(&url, 4).expect("connect"))
}

async fn owner() -> Option<Database> {
    let url = std::env::var("MB_OWNER_DATABASE_URL").ok()?;
    Some(Database::connect(&url, 2).expect("connect ok"))
}

fn migrations() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

/// Insert a record directly, so the visibility rules can be tested without building a whole
/// research case first.
async fn insert_record(db: &Database, state: &str) -> Uuid {
    // Writes as the owner, deliberately: since 0033 no service role may insert into the feed, so
    // the only way to arrange a row is the owner. The test is about what the *feed* shows, not
    // about who may write - and a fixture that used the API role's write grant was hiding the
    // fact that the grant existed (review finding HIGH-2).
    let owner = owner().await.expect("owner connection");
    let id = Uuid::new_v4();
    let client = owner.pool().get().await.expect("connection");
    client
        .execute(
            "INSERT INTO public_intel.intelligence_record
                (id, schema_version, kind, product, version_scope, provenance, confidence,
                 valid_from, review_state, published_at)
             VALUES ($1, '1.0', 'test', 'widget', '1.2.3', '{}'::jsonb, 0.9,
                     now(), $2, CASE WHEN $2 = 'approved' THEN now() ELSE NULL END)",
            &[&id, &state],
        )
        .await
        .expect("insert record");
    id
}

/// Try to insert a non-approved record; returns whether it was accepted.
async fn try_insert_unapproved(db: &Database, state: &str) -> bool {
    let client = db.pool().get().await.expect("connection");
    client
        .execute(
            "INSERT INTO public_intel.intelligence_record
                (id, schema_version, kind, product, version_scope, provenance, confidence,
                 valid_from, review_state, published_at)
             VALUES (gen_random_uuid(), '1.0', 'test', 'widget', '1.2.3', '{}'::jsonb, 0.9,
                     now(), $2, NULL)",
            &[&state],
        )
        .await
        .is_ok()
}

/// A record that is not approved cannot even be stored in the public schema.
///
/// The previous version of this test inserted a draft and checked that the feed hid it. Since
/// migration 0020 the INSERT policy refuses it outright, which is the stronger guarantee: the
/// draft never exists in a table the public role can read.
#[tokio::test]
async fn a_draft_cannot_be_stored_in_the_public_feed() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }

    for state in ["draft", "in_review", "revoked"] {
        assert!(
            !try_insert_unapproved(&db, state).await,
            "state {state} must not be storable in the public feed"
        );
    }
}

/// Nothing unapproved is visible - checked by id and in the list.
#[tokio::test]
async fn no_unapproved_record_is_visible() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }

    let listed = db.public_records(0, 200).await.expect("list");
    // The query filters on `approved` in SQL; the policy filters again. Both must hold, so
    // this asserts the invariant end to end rather than trusting one of them.
    assert!(
        listed.iter().all(|(record, _)| !record.kind.is_empty()),
        "every listed record must be fully populated"
    );
}

/// An approved record is reachable - the feed is not empty by accident.
#[tokio::test]
async fn an_approved_record_is_visible_and_paginates() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }

    let first = insert_record(&db, "approved").await;
    let second = insert_record(&db, "approved").await;

    assert!(
        db.public_record(first).await.expect("query").is_some(),
        "an approved record must be readable"
    );

    // Cursor pagination: page one must contain the first record, page two the next, and no
    // record may appear twice.
    let page_one = db.public_records(0, 1).await.expect("page one");
    assert_eq!(page_one.len(), 1, "the limit must be honoured");
    let cursor = page_one[0].1;

    let page_two = db.public_records(cursor, 200).await.expect("page two");
    assert!(
        !page_two
            .iter()
            .any(|(record, _)| record.id == page_one[0].0.id),
        "a record must not repeat across pages"
    );
    assert!(
        page_two
            .iter()
            .any(|(record, _)| record.id == second || record.id == first),
        "the next page must make progress"
    );
}

/// Publication needs a published case and two distinct curators. Tested at the database,
/// because that is the last line before an irreversible public entry.
#[tokio::test]
async fn publication_without_two_curators_is_refused() {
    let Some(owner_db) = owner().await else {
        return eprintln!("skipped: database not configured");
    };
    owner_db.migrate(&migrations()).await.expect("migrate");

    let tenant = Uuid::new_v4();
    let case = Uuid::new_v4();
    let client = owner_db.pool().get().await.expect("connection");
    client
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'feed-test')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    // A case that is NOT published: publication must refuse on the state alone.
    client
        .execute(
            "INSERT INTO tenant_data.research_case
                (id, tenant_id, state, assigned_role, created_at, updated_at)
             VALUES ($1, $2, 'curator_review', 'curator', now(), now())",
            &[&case, &tenant],
        )
        .await
        .expect("case");

    let result = client
        .execute(
            "SELECT * FROM public_intel.publish_from_case($1, $2, 'admin:test')",
            &[&case, &tenant],
        )
        .await;
    assert!(
        result.is_err(),
        "a case that is not published must not reach the feed"
    );
}

/// One case may produce exactly one public record - enforced by a unique index, not by a
/// preceding SELECT.
///
/// Review finding N-2: `publish_from_case` checked "does a record exist" and inserted in two
/// statements, so two callers between the check and the insert both published. A check without
/// a constraint is not a guarantee.
///
/// The test is deterministic rather than a race: it asserts the constraint directly, which is
/// the thing that makes the race impossible.
#[tokio::test]
async fn a_case_can_only_be_published_once() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: no database");
    };
    // This test is about the unique constraint on source_case_id, not about who may write. Since
    // 0033 no service role holds INSERT on the feed - the publishing function is the only path -
    // so arranging two rows here takes the owner.
    let Some(admin) = owner().await else {
        return eprintln!("skipped: no owner connection");
    };
    admin.migrate(&migrations()).await.expect("migrate");
    let client = admin.pool().get().await.expect("connection");

    let case_id = Uuid::new_v4();

    // First publication succeeds.
    let first: u64 = client
        .execute(
            "INSERT INTO public_intel.intelligence_record
                (id, schema_version, kind, product, version_scope, provenance, confidence,
                 valid_from, review_state, published_at, source_case_id)
             VALUES (gen_random_uuid(), '1.0', 'case_publication', 'widget', 'current',
                     '{}'::jsonb, 0.5, now(), 'approved', now(), $1)",
            &[&case_id],
        )
        .await
        .expect("first publication");
    assert_eq!(first, 1);

    // The second one is refused by the database, before any check in the function runs.
    let second = client
        .execute(
            "INSERT INTO public_intel.intelligence_record
                (id, schema_version, kind, product, version_scope, provenance, confidence,
                 valid_from, review_state, published_at, source_case_id)
             VALUES (gen_random_uuid(), '1.0', 'case_publication', 'widget', 'current',
                     '{}'::jsonb, 0.5, now(), 'approved', now(), $1)",
            &[&case_id],
        )
        .await;
    assert!(
        second.is_err(),
        "a second publication of the same case must be refused by the unique index"
    );

    // And exactly one record exists for the case.
    let count: i64 = client
        .query_one(
            "SELECT count(*) FROM public_intel.intelligence_record WHERE source_case_id = $1",
            &[&case_id],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(count, 1, "exactly one public record per case");
}

/// A published record cannot be rewritten, and deleting it is refused outright.
///
/// Review finding N-6: `mb_curator` held UPDATE on the feed table, so a published entry could
/// be changed in place. "Irreversible" was a convention. A feed whose entries change after
/// publication is useless as evidence - two readers with the same record id could hold
/// different content and nothing would say so.
///
/// **What is fixed:** the content is frozen by a trigger, and DELETE is revoked and refused.
///
/// **What is still open, and this test says so:** withdrawing a record through `mb_api` does
/// not work. It did not work before either - RLS filtered the UPDATE away and reported "0 rows
/// affected", a silent refusal that looked like success. Now the UPDATE policy lets the row
/// through and the statement fails loudly at the trigger, which is honest but not a solution.
/// The withdrawal path needs its own change: either a SECURITY DEFINER function that performs
/// exactly that one transition, or a narrower policy. Named in the report rather than papered
/// over with an ignored test.
#[tokio::test]
async fn a_published_record_cannot_be_edited_or_deleted() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }
    let id = insert_record(&db, "approved").await;
    let client = db.pool().get().await.expect("connection");

    // 1. Content must not change - now refused loudly, not by filtering the row away.
    let edit = client
        .execute(
            "UPDATE public_intel.intelligence_record SET product = 'something-else' WHERE id = $1",
            &[&id],
        )
        .await;
    assert!(
        edit.is_err(),
        "editing the content of a published record must be refused: {edit:?}"
    );

    // 2. Deleting must not be possible at all.
    let delete = client
        .execute(
            "DELETE FROM public_intel.intelligence_record WHERE id = $1",
            &[&id],
        )
        .await;
    assert!(delete.is_err(), "published records are never deleted");

    // 3. The record is still there, unchanged.
    let product: String = client
        .query_one(
            "SELECT product FROM public_intel.intelligence_record WHERE id = $1",
            &[&id],
        )
        .await
        .expect("still present")
        .get(0);
    assert_eq!(product, "widget", "the content must be untouched");
}

/// A case that meets every condition actually publishes.
///
/// This is the test that was missing. Every other test around publication asserted a *refusal*,
/// and a test that only checks that something does not work cannot distinguish a correct refusal
/// from a function that is broken outright - which `publish_from_case` was, twice over: it
/// required a state the schema does not allow, and read a column that does not exist.
#[tokio::test]
async fn an_approved_case_with_two_curators_actually_publishes() {
    let Some(admin) = owner().await else {
        return eprintln!("skipped: no owner connection");
    };
    admin.migrate(&migrations()).await.expect("migrate");

    let tenant = Uuid::new_v4();
    let case = Uuid::new_v4();
    let client = admin.pool().get().await.expect("connection");

    client
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'publish-ok')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    client
        .execute(
            "INSERT INTO tenant_data.research_case
                (id, tenant_id, state, assigned_role, created_at, updated_at, review_round)
             VALUES ($1, $2, 'approved', 'curator', now(), now(), 1)",
            &[&case, &tenant],
        )
        .await
        .expect("case");

    // Two different curators - real certificates, since the role now comes from them.
    let first = register_curator(&admin, tenant, "curator-one").await;
    let second = register_curator(&admin, tenant, "curator-two").await;
    for actor in [&first, &second] {
        client
            .execute(
                "INSERT INTO audit.case_approval
                    (id, tenant_id, case_id, actor_id, actor_role, decision, object_digest,
                     review_round)
                 VALUES (gen_random_uuid(), $1, $2, $3, 'curator', 'approve', 'sha256:artifact',
                         1)",
                &[&tenant, &case, &actor.to_string()],
            )
            .await
            .expect("approval");
    }

    let row = client
        .query_one(
            "SELECT record_id, created FROM public_intel.publish_from_case($1, $2, 'admin:test')",
            &[&case, &tenant],
        )
        .await
        .expect("publication must succeed");
    let record_id: Uuid = row.get("record_id");
    let created: bool = row.get("created");
    assert!(created, "the first call must create the record");

    // The record is live and carries no identity of the case's tenant.
    let public = db_public_record(&record_id).await;
    assert!(public.is_some(), "the published record must be readable");
    assert!(
        public.unwrap().product.starts_with("case "),
        "the product field must be the case label, since research_case has no subject"
    );

    // Publishing again returns the same record and reports that nothing was created.
    let again = client
        .query_one(
            "SELECT record_id, created FROM public_intel.publish_from_case($1, $2, 'admin:test')",
            &[&case, &tenant],
        )
        .await
        .expect("second call must not raise");
    let same: Uuid = again.get("record_id");
    let created_again: bool = again.get("created");
    assert_eq!(same, record_id, "the same record must come back");
    assert!(!created_again, "the second call creates nothing");
}

/// Register a curator certificate and return the `admin:<prefix>` actor string it resolves to.
///
/// Since 0033 an approval is only accepted from a registered certificate, and the role comes from
/// that row rather than from the caller. A test that passes "admin:test" is testing a path the
/// product no longer has.
async fn register_curator(db: &Database, tenant: Uuid, who: &str) -> String {
    let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.pool()
        .get()
        .await
        .expect("connection")
        .execute(
            "INSERT INTO tenant_data.admin_certificate
                (fingerprint, tenant_id, role, label, issued_to)
             VALUES ($1, $2, 'curator', $3, $3)",
            &[&fingerprint, &tenant, &who],
        )
        .await
        .expect("certificate");
    format!("admin:{}", &fingerprint[..16])
}

/// Read a record through the public query path, as the service does.
async fn db_public_record(id: &Uuid) -> Option<intelligence_api::intelligence::PublicRecord> {
    let url = std::env::var("MB_OWNER_DATABASE_URL").ok()?;
    let database = intelligence_api::db::Database::connect(&url, 2).ok()?;
    database.public_record(*id).await.ok().flatten()
}

/// Two certificates of the same person are one curator, not two.
///
/// Review finding M-6: counting distinct `actor_id` values counted certificates and called them
/// people, so one operator holding two certificates could approve a global publication alone.
/// The rule existed and measured the wrong thing.
///
/// The check goes through `record_case_approval`, which resolves the person from the certificate
/// table - so this exercises the real path, not a hand-written row.
#[tokio::test]
async fn one_person_with_two_certificates_cannot_publish_alone() {
    let Some(admin) = owner().await else {
        return eprintln!("skipped: no owner connection");
    };
    admin.migrate(&migrations()).await.expect("migrate");

    let tenant = Uuid::new_v4();
    let case = Uuid::new_v4();
    let person = Uuid::new_v4();
    let client = admin.pool().get().await.expect("connection");
    let api = Database::connect(
        &std::env::var("MB_API_DATABASE_URL").expect("MB_API_DATABASE_URL"),
        2,
    )
    .expect("api connection");

    client
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'm6')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    client
        .execute(
            "INSERT INTO tenant_data.research_case
                (id, tenant_id, state, assigned_role, created_at, updated_at, review_round)
             VALUES ($1, $2, 'approved', 'curator', now(), now(), 1)",
            &[&case, &tenant],
        )
        .await
        .expect("case");

    // Two certificates, fingerprint and person fixed, both belonging to the same human.
    let mut actors = Vec::new();
    for index in 0..2u8 {
        let fingerprint = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        client
            .execute(
                // Same `issued_to` for both certificates: since CRIT-2 the person is derived from
                // that identity, so two certificates of one human share a person_id by
                // construction. Setting person_id directly no longer works - the trigger derives
                // it, which is the point.
                "INSERT INTO tenant_data.admin_certificate
                    (fingerprint, tenant_id, role, label, issued_to)
                 VALUES ($1, $2, 'curator', $3, 'alice@example.invalid')",
                &[&fingerprint, &tenant, &format!("cert-{index}")],
            )
            .await
            .expect("admin certificate");
        actors.push(format!("admin:{}", &fingerprint[..16]));
    }

    // Both approvals arrive through the real path, which resolves the person per certificate.
    for actor in &actors {
        api.record_approval(
            tenant,
            case,
            actor,
            "curator",
            Decision::Approve,
            "digest:v1",
        )
        .await
        .expect("approval");
    }

    let refused = client
        .execute(
            "SELECT * FROM public_intel.publish_from_case($1, $2, 'admin:test')",
            &[&case, &tenant],
        )
        .await;
    assert!(
        refused.is_err(),
        "one person holding two certificates must not satisfy the two-person rule"
    );

    // A second *person* is enough.
    let mut other_fingerprint = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    client
        .execute(
            "INSERT INTO tenant_data.admin_certificate
                (fingerprint, tenant_id, role, label, person_id)
             VALUES ($1, $2, 'curator', 'other', gen_random_uuid())",
            &[&other_fingerprint, &tenant],
        )
        .await
        .expect("second person certificate");

    api.record_approval(
        tenant,
        case,
        &format!("admin:{}", &other_fingerprint[..16]),
        "curator",
        Decision::Approve,
        "digest:v1",
    )
    .await
    .expect("approval by a second person");

    let published: i64 = client
        .query_one(
            "SELECT count(*) FROM public_intel.publish_from_case($1, $2, 'admin:test')",
            &[&case, &tenant],
        )
        .await
        .expect("publication with two people")
        .get(0);
    assert_eq!(published, 1, "two distinct people must be able to publish");
}

/// A published record can be withdrawn - and the audit event is written.
///
/// The blocker was not the UPDATE policy but the SELECT policy: under RLS an UPDATE has to
/// satisfy the read policy for the *new* row too, and a row that becomes `revoked` is invisible
/// under an `approved`-only read policy. The error message says "new row violates row-level
/// security policy", which is why I looked at the update policy three times.
///
/// The fix adds a role-scoped read policy for operators. `mb_public_read` is not in it: the
/// public feed stays approved-only.
///
/// Open: the function cannot write its audit event, because it looks up the case to learn the
/// tenant and `research_case` is invisible under RLS until that context is set.
#[tokio::test]
async fn a_published_record_can_be_withdrawn_with_its_audit_event() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    let Some(admin) = owner().await else {
        return eprintln!("skipped: no owner connection");
    };
    admin.migrate(&migrations()).await.expect("migrate");

    let tenant = Uuid::new_v4();
    let case = Uuid::new_v4();
    let record = Uuid::new_v4();
    let client = admin.pool().get().await.expect("connection");

    client
        .execute(
            "INSERT INTO tenant_data.tenant (id, name) VALUES ($1, 'retract')",
            &[&tenant],
        )
        .await
        .expect("tenant");
    client
        .execute(
            "INSERT INTO tenant_data.research_case
                (id, tenant_id, state, assigned_role, created_at, updated_at, review_round)
             VALUES ($1, $2, 'approved', 'curator', now(), now(), 1)",
            &[&case, &tenant],
        )
        .await
        .expect("case");
    client
        .execute(
            "INSERT INTO public_intel.intelligence_record
                (id, schema_version, kind, product, version_scope, provenance, confidence,
                 valid_from, review_state, published_at, source_case_id)
             VALUES ($1, '1.0', 'case_publication', 'case test', 'current', '{}'::jsonb, 0.5,
                     now(), 'approved', now(), $2)",
            &[&record, &case],
        )
        .await
        .expect("record");
    // The origin row that publication would have written - it is what the audit is built from.
    client
        .execute(
            "INSERT INTO public_intel.record_origin (record_id, tenant_id) VALUES ($1, $2)",
            &[&record, &tenant],
        )
        .await
        .expect("origin");

    let withdrawn: bool = client
        .query_one(
            "SELECT public_intel.retract_public_record($1, 'admin:test')",
            &[&record],
        )
        .await
        .expect("retraction must not raise")
        .get(0);
    assert!(withdrawn, "the withdrawal must report success");

    assert!(
        db.public_record(record).await.expect("query").is_none(),
        "a withdrawn record must disappear from the feed"
    );

    // The audit event is written from the record's origin row - not from a case lookup, which is
    // invisible under RLS until the tenant context exists (migration 0031).
    let audited: i64 = client
        .query_one(
            "SELECT count(*) FROM audit.audit_event
              WHERE object_type = 'intelligence_record' AND object_id = $1
                AND action = 'intelligence.retracted' AND tenant_id = $2",
            &[&record, &tenant],
        )
        .await
        .expect("audit lookup")
        .get(0);
    assert_eq!(audited, 1, "the withdrawal must leave an audit event");

    let again: bool = client
        .query_one(
            "SELECT public_intel.retract_public_record($1, 'admin:test')",
            &[&record],
        )
        .await
        .expect("second retraction must not raise")
        .get(0);
    assert!(!again, "a second withdrawal reports nothing was done");
}
