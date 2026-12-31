//! **Note on test sharpness, measured rather than assumed.** Removing
//! `enforce_body_limit` from the device router keeps the device assertions green:
//! Measured: without the layer the oversized device request still answers 413 with
//! `lookups() == 0`, so axum's own `DefaultBodyLimit` already refuses before identity
//! resolution in this `oneshot` path. I could not pin down *why* it refuses that
//! early - it is documented here as an observation, not as an explanation, and the
//! note is not a licence to delete the outer guard: it is the only guard on the admin
//! and enrollment routers, where the same test does go red (500, one lookup) once the
//! layer is removed.
//!
//! The gate the review demanded: the body limit holds *before* identity resolution,
//! for declared and undeclared lengths alike.
//!
//! A status-code assertion is not enough. "413" and "the resolver failed, so we
//! answered 500" are different outcomes, but a test that only looks at the status can
//! pass for the wrong reason when the layer ordering changes. These tests count
//! resolver calls instead: a refused request must show **zero**.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use intelligence_api::db::Database;
use intelligence_api::http::{
    admin_router, device_router, enrollment_router, AppState, ClientFingerprint,
};
use std::sync::Arc;
use tower::ServiceExt;

const LIMIT: usize = 65_536;

/// A pool that can never connect. If the resolver is reached it fails and the caller
/// sees a 500 - which is exactly how these tests detect a wrong ordering.
fn unreachable_state() -> Arc<AppState> {
    let database = Database::connect("host=127.0.0.1 port=1 user=nobody dbname=nobody", 2)
        .expect("pool construction does not connect");
    Arc::new(AppState::new(database))
}

/// Every fixture carries a verified fingerprint. Without it the identity middleware
/// answers 401 before it ever counts a lookup, and a "zero lookups" assertion would
/// pass for the wrong reason - which is exactly the trap this file exists to avoid.
fn with_fingerprint(mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ClientFingerprint("0".repeat(64)));
    request
}

fn post(uri: &str, body: Vec<u8>, declared: Option<usize>) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(length) = declared {
        builder = builder.header("content-length", length.to_string());
    }
    with_fingerprint(builder.body(Body::from(body)).expect("request"))
}

/// A body without a computable length: an iterator of chunks, which is what a chunked
/// upload looks like. `Body::from_vec` would carry an exact `size_hint`; this does not.
fn streamed_body(total: usize) -> Body {
    // `stream::iter` over a Vec carries an exact size_hint, so axum would know the
    // length in advance and the test would not exercise the streaming path at all.
    // `unfold` reports no size, which is what a chunked upload looks like.
    let body = futures_util::stream::unfold(0usize, move |written| async move {
        if written >= total {
            return None;
        }
        let take = 8 * 1024.min(total - written);
        let chunk: Result<Vec<u8>, std::io::Error> = Ok(vec![b'x'; take]);
        Some((chunk, written + take))
    });
    Body::from_stream(body)
}

// ---------------------------------------------------------------- declared length

#[tokio::test]
async fn a_declared_oversized_body_is_refused_without_a_lookup() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    let response = app
        .oneshot(post(
            "/v1/incidents",
            vec![b'x'; LIMIT + 1],
            Some(LIMIT + 1),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        state.lookups(),
        0,
        "an oversized request must not reach the identity resolver"
    );
}

#[tokio::test]
async fn one_byte_over_the_limit_is_refused() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    let response = app
        .oneshot(post(
            "/v1/incidents",
            vec![b'x'; LIMIT + 1],
            Some(LIMIT + 1),
        ))
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(state.lookups(), 0);
}

// ---------------------------------------------------------------- no declared length

#[tokio::test]
async fn an_undeclared_oversized_body_is_refused_without_a_lookup() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    let request = post("/v1/incidents", vec![b'x'; LIMIT + 1], None);
    assert!(
        request.headers().get("content-length").is_none(),
        "the fixture must not declare a length"
    );

    let response = app.oneshot(request).await.expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        state.lookups(),
        0,
        "a body without Content-Length must be bounded before identity resolution"
    );
}

#[tokio::test]
async fn a_streamed_oversized_body_is_refused_without_a_lookup() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    let request = with_fingerprint(
        Request::builder()
            .method("POST")
            .uri("/v1/incidents")
            .body(streamed_body(LIMIT * 2))
            .expect("request"),
    );

    let response = app.oneshot(request).await.expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(state.lookups(), 0);
}

// ---------------------------------------------------------------- boundary values

/// Exactly at the limit the size gate lets the request through: the refusal then comes
/// from identity resolution (which cannot resolve anything here), not from the gate.
#[tokio::test]
async fn a_body_at_the_limit_passes_the_size_gate() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    let response = app
        .oneshot(post("/v1/incidents", vec![b'x'; LIMIT], Some(LIMIT)))
        .await
        .expect("response");

    assert_ne!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "a body of exactly {LIMIT} bytes must not be refused by the size gate"
    );
    assert_eq!(
        state.lookups(),
        1,
        "at the limit the request does reach identity resolution"
    );
}

// ---------------------------------------------------------------- every body route

/// The limit is not a property of `/v1/incidents`: it applies to operator and
/// enrollment surfaces too, and the operation surface is reachable with an
/// unregistered certificate.
#[tokio::test]
async fn the_limit_applies_to_operator_and_enrollment_routes() {
    for (label, router) in [
        ("admin", admin_router(unreachable_state())),
        ("enrollment", enrollment_router(unreachable_state())),
    ] {
        let response = router
            .oneshot(post(
                "/v1/device-enrollments",
                vec![b'x'; LIMIT + 1],
                Some(LIMIT + 1),
            ))
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{label} router must enforce the same limit"
        );
    }
}

#[tokio::test]
async fn an_undeclared_stream_is_bounded_on_enrollment() {
    let state = unreachable_state();
    let app = enrollment_router(state.clone());

    let request = with_fingerprint(
        Request::builder()
            .method("POST")
            .uri("/v1/device-enrollments/claim")
            .body(streamed_body(LIMIT * 2))
            .expect("request"),
    );

    let response = app.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(state.lookups(), 0);
}

/// A stream that delivers too much and then stalls must be answered, not awaited. The
/// timeout is the assertion: without cancellation this test would hang.
#[tokio::test]
async fn a_stalling_oversized_stream_is_cancelled() {
    let state = unreachable_state();
    let app = device_router(state.clone());

    // no size hint on purpose: the server must not know how much is coming
    let body = Body::from_stream(futures_util::stream::unfold(0usize, |state| async move {
        match state {
            0 => Some((Ok::<Vec<u8>, std::io::Error>(vec![b'x'; LIMIT]), 1usize)),
            // more data than the limit allows, and then the stream stops producing
            1 => Some((Ok::<Vec<u8>, std::io::Error>(vec![b'y'; 1024]), 2usize)),
            _ => std::future::pending::<Option<(Result<Vec<u8>, std::io::Error>, usize)>>().await,
        }
    }));

    let request = with_fingerprint(
        Request::builder()
            .method("POST")
            .uri("/v1/incidents")
            .body(body)
            .expect("request"),
    );

    let response = tokio::time::timeout(std::time::Duration::from_secs(5), app.oneshot(request))
        .await
        .expect("the body limit must not wait for a stalling stream")
        .expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(state.lookups(), 0);
}

/// A rejected oversized request must still answer in the RFC 9457 shape.
#[tokio::test]
async fn the_refusal_uses_problem_json() {
    let app = device_router(unreachable_state());
    let response = app
        .oneshot(post(
            "/v1/incidents",
            vec![b'x'; LIMIT + 1],
            Some(LIMIT + 1),
        ))
        .await
        .expect("response");

    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert_eq!(content_type, "application/problem+json");
}
