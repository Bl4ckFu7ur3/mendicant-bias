//! C-15: nothing sensitive may appear in a response body.
//!
//! The error paths are written so they never echo a payload, a query or a database
//! message. That claim needs a test, otherwise it is a comment.
//!
//! Each request below carries a marker string in a place that triggers a rejection.
//! The assertion is always the same: the marker must not come back.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use intelligence_api::db::Database;
use intelligence_api::http::{device_router, AppState, ClientFingerprint};
use std::sync::Arc;
use tower::ServiceExt;

const MARKER: &str = "SECRET-MARKER-4f1c9a-do-not-echo";

fn unreachable_state() -> Arc<AppState> {
    let database = Database::connect("host=127.0.0.1 port=1 user=nobody dbname=nobody", 4)
        .expect("pool construction does not connect");
    Arc::new(AppState::new(database))
}

async fn body_text(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).to_string()
}

/// Invalid JSON must not be quoted back. serde's messages contain fragments of the
/// payload, which is exactly what must not travel.
#[tokio::test]
async fn an_invalid_body_is_not_echoed() {
    let app = device_router(unreachable_state());
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/incidents")
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"summary":"{MARKER}"#)))
        .expect("request");
    request
        .extensions_mut()
        .insert(ClientFingerprint("0".repeat(64)));

    let response = app.oneshot(request).await.expect("response");
    let body = body_text(response).await;
    assert!(
        !body.contains(MARKER),
        "the rejection echoed the payload: {body}"
    );
}

/// A body over the limit must be refused without inspection and without echoing.
#[tokio::test]
async fn an_oversized_body_is_not_echoed() {
    let app = device_router(unreachable_state());
    let mut payload = MARKER.as_bytes().to_vec();
    payload.resize(65_537, b'x');

    // a real client declares the length; without it the extractor limit is the hard
    // stop and the early layer cannot judge
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/incidents")
        .header("content-type", "application/json")
        .header("content-length", payload.len().to_string())
        .body(Body::from(payload))
        .expect("request");
    request
        .extensions_mut()
        .insert(ClientFingerprint("0".repeat(64)));

    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let body = body_text(response).await;

    // the size is settled before identity resolution runs
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "an oversized request must be refused before any identity lookup"
    );
    assert!(
        !body.contains(MARKER),
        "the rejection echoed the payload: {body}"
    );
}

/// A database that cannot be reached produces a generic 500 with no detail, no
/// SQLSTATE, no connection string.
#[tokio::test]
async fn a_database_failure_stays_opaque() {
    let app = device_router(unreachable_state());
    let mut request = Request::builder()
        .uri("/v1/devices/me")
        .body(Body::empty())
        .expect("request");
    request
        .extensions_mut()
        .insert(ClientFingerprint("0".repeat(64)));

    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let body = body_text(response).await;

    assert_ne!(status, StatusCode::OK);
    for forbidden in [
        "sqlstate",
        "user=nobody",
        "dbname=nobody",
        "127.0.0.1",
        "password",
        MARKER,
    ] {
        assert!(
            !body.to_lowercase().contains(&forbidden.to_lowercase()),
            "a failing request leaked {forbidden:?}: {body}"
        );
    }
}

/// The problem document carries a stable type and a title, and nothing else that
/// could hint at internals - asserted on a real rejection.
#[tokio::test]
async fn problem_documents_carry_no_internal_detail() {
    let app = device_router(unreachable_state());
    let request = Request::builder()
        .uri("/v1/devices/me")
        .body(Body::empty())
        .expect("request");

    let response = app.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_text(response).await;

    assert!(body.contains("missing-client-certificate"));
    for forbidden in ["sqlstate", "postgres", "tenant_data", "public_intel"] {
        assert!(
            !body.contains(forbidden),
            "the problem document mentions {forbidden}: {body}"
        );
    }
}
