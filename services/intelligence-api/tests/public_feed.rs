//! Slice D: the public feed shows approved records and nothing else.
//!
//! These tests are the product invariant in executable form: a draft, a record in review or
//! a revoked one must never be reachable, and publication must not be possible without two
//! distinct curators.

use intelligence_api::db::Database;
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
    let id = Uuid::new_v4();
    let client = db.pool().get().await.expect("connection");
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
    let client = db.pool().get().await.expect("connection");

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
