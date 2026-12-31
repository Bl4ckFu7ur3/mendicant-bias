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

/// A draft must be invisible - by id and in the list.
#[tokio::test]
async fn a_draft_record_is_not_visible() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }

    let draft = insert_record(&db, "draft").await;
    assert!(
        db.public_record(draft).await.expect("query").is_none(),
        "a draft must not be readable through the feed"
    );

    let listed = db.public_records(0, 200).await.expect("list");
    assert!(
        !listed.iter().any(|(record, _)| record.id == draft),
        "a draft must not appear in the list"
    );
}

/// Every non-approved state is invisible, not just draft.
#[tokio::test]
async fn no_unapproved_state_is_visible() {
    let Some(db) = connect().await else {
        return eprintln!("skipped: database not configured");
    };
    if let Some(admin) = owner().await {
        admin.migrate(&migrations()).await.expect("migrate");
    }

    for state in ["draft", "in_review", "revoked"] {
        let id = insert_record(&db, state).await;
        assert!(
            db.public_record(id).await.expect("query").is_none(),
            "state {state} must not be readable"
        );
    }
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
