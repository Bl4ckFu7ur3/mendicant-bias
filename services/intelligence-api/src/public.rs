//! The public listener: an HTTPS endpoint that serves **only** the intelligence feed.
//!
//! Everything else in this service requires a client certificate. The feed deliberately does
//! not - published intelligence is meant to be read by anyone, and requiring a certificate
//! would make it a members-only service. That makes this listener the one place where an
//! anonymous caller can reach this process, so it is built with a narrow scope:
//!
//! * **its own router**, containing the two feed routes and nothing else. A separate
//!   listener that mounted the mTLS router without client auth would expose enrollment,
//!   consent and the research API to the world - the failure mode this module exists to
//!   prevent;
//! * **its own TLS configuration**, with no client-certificate verifier at all;
//! * **its own rate limiter**, because an anonymous endpoint is the easiest thing in the
//!   system to flood;
//! * **off by default**. Without `MB_FEED_BIND` there is no listener, no port and no
//!   surface. Turning it on is an explicit deployment decision.
//!
//! What it cannot do: write anything. Every route here is `GET`, and the handlers read
//! `approved` rows through a database function that has no other mode.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;

use crate::http::AppState;

/// Router for the public listener. Deliberately small - see the module docs.
pub fn public_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/v1/intelligence/records",
            axum::routing::get(crate::intelligence::list),
        )
        .route(
            "/v1/intelligence/records/{record_id}",
            axum::routing::get(crate::intelligence::get),
        )
        // A health endpoint without identity, so an operator can see the listener is up
        // without being able to reach anything else through it.
        .route("/healthz", axum::routing::get(health))
        // Anonymous callers are the easiest thing in the system to flood. The key is the
        // peer address, injected by the listener as a request extension.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            rate_limit_public,
        ))
        .with_state(state)
}

/// Rate limit per peer address on the public listener.
async fn rate_limit_public(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let peer = request
        .extensions()
        .get::<PeerAddress>()
        .map(|peer| peer.0.clone())
        .unwrap_or_else(|| "unknown".to_string());

    match state.limits.feed.check(&format!("feed:{peer}")) {
        crate::ratelimit::Decision::Allowed => next.run(request).await,
        crate::ratelimit::Decision::Denied { retry_after } => {
            crate::http::too_many_requests(retry_after)
        }
    }
}

/// The peer address, put into request extensions by the public listener.
#[derive(Debug, Clone)]
pub struct PeerAddress(pub String);

async fn health() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({"status": "ok", "scope": "public"})),
    )
        .into_response()
}

/// Is this bind address acceptable for the public listener?
///
/// Public means public: unlike the management listener there is no loopback requirement
/// here. What *is* refused is a wildcard address without an explicit acknowledgement,
/// because binding `0.0.0.0` by accident is how an internal service ends up on the
/// internet.
pub fn check_bind(bind: &str, allow_wildcard: bool) -> Result<SocketAddr, String> {
    let address: SocketAddr = bind
        .parse()
        .map_err(|error| format!("MB_FEED_BIND is not an address ({bind}): {error}"))?;

    let wildcard = address.ip().is_unspecified();
    if wildcard && !allow_wildcard {
        return Err(format!(
            "MB_FEED_BIND is {address}, which accepts connections on every interface. \
             This listener has no client authentication. Set MB_FEED_ALLOW_WILDCARD=1 if \
             that is really intended, or bind a specific address."
        ));
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_specific_address_is_accepted() {
        assert!(check_bind("127.0.0.1:8444", false).is_ok());
        assert!(check_bind("192.0.2.10:8444", false).is_ok());
    }

    #[test]
    fn a_wildcard_needs_an_explicit_acknowledgement() {
        let error = check_bind("0.0.0.0:8444", false).expect_err("must be refused");
        assert!(error.contains("every interface"), "got: {error}");
        assert!(
            check_bind("0.0.0.0:8444", true).is_ok(),
            "an explicit acknowledgement must be enough"
        );
    }

    #[test]
    fn garbage_is_refused() {
        assert!(check_bind("not-an-address", false).is_err());
        assert!(
            check_bind("127.0.0.1", false).is_err(),
            "a port is required"
        );
    }

    #[test]
    fn the_public_router_exposes_no_write_route() {
        // Structural check: the public listener must not contain a single write verb. A
        // POST here would give the internet a write path into a service that has none -
        // and a count of `get(` versus all route helpers is too fragile to prove that
        // (middleware and comments defeat it). The absence of the verbs is the property.
        let source = include_str!("public.rs");
        // The verbs are assembled at runtime so this test does not match itself: a spelled
        // out verb in the source - even in a comment - would be found by the search.
        for verb in [
            ["::po", "st("],
            ["::pu", "t("],
            ["::pat", "ch("],
            ["::del", "ete("],
        ] {
            let needle = format!("{}{}", verb[0], verb[1]);
            assert!(
                !source.contains(&needle),
                "the public listener must not expose {needle}"
            );
        }
    }
}
