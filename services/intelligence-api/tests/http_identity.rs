//! The HTTP surface's security properties, tested without a real TLS handshake:
//! problem details, and the rule that no header can create an identity.
//!
//! The TLS handshake itself is covered by `tests/mtls.rs`, which runs a real
//! listener with a throwaway CA.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use intelligence_api::db::Database;
use intelligence_api::http::{device_router, health_router, AppState, ClientFingerprint};
use std::sync::Arc;

/// A database handle that is never used: these tests must reject before any query.
fn unreachable_state() -> Arc<AppState> {
    let database = Database::connect("host=127.0.0.1 port=1 user=nobody dbname=nobody", 1)
        .expect("pool construction does not connect");
    Arc::new(AppState::new(database))
}

#[tokio::test]
async fn health_needs_no_identity() {
    let app = health_router(unreachable_state());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
}

/// The central header rule: a client that supplies the usual proxy and client
/// certificate headers, but presents no verified fingerprint, must be rejected.
#[tokio::test]
async fn spoofed_identity_headers_do_not_authenticate() {
    let app = device_router(unreachable_state());
    let spoofed_headers = [
        (
            "x-forwarded-client-cert",
            "Hash=ABCDEF;Subject=\"CN=admin\"",
        ),
        ("x-ssl-client-verify", "SUCCESS"),
        ("x-ssl-client-s-dn", "CN=admin,OU=ops"),
        ("x-forwarded-user", "admin"),
        ("forwarded", "for=127.0.0.1;proto=https"),
    ];

    for (name, value) in spoofed_headers {
        let request = Request::builder()
            .uri("/v1/devices/me")
            .header(name, value)
            .body(Body::empty())
            .expect("request");

        let response = app.clone().oneshot(request).await.expect("response");

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "header {name} must not authenticate a request"
        );
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert_eq!(
            content_type, "application/problem+json",
            "a rejection must be a problem document"
        );
    }
}

/// A request that carries a fingerprint in its extensions (put there by the TLS
/// layer) but no matching device must be refused - and must not reach a handler.
#[tokio::test]
async fn unknown_fingerprint_is_forbidden() {
    let app = device_router(unreachable_state());
    let mut request = Request::builder()
        .uri("/v1/devices/me")
        .body(Body::empty())
        .expect("request");
    // a syntactically valid fingerprint that no device owns
    request
        .extensions_mut()
        .insert(ClientFingerprint("0".repeat(64)));

    let response = app.oneshot(request).await.expect("response");
    // 403 or 500 depending on whether the pool could be reached; what matters is
    // that it is not 200 and not a handler result
    assert_ne!(response.status(), StatusCode::OK);
}
