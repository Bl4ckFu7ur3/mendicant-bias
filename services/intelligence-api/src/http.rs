//! HTTP layer: RFC 9457 problem details, routing, and the identity extractor.
//!
//! Two rules shape this module:
//!
//! 1. **Errors are machine-readable.** Every failure is `application/problem+json`
//!    with `type`, `title`, `status` and a stable `type` URI, so a client can branch
//!    on the type instead of parsing prose.
//! 2. **Identity comes from the connection, not the request.** The handler receives
//!    a [`DeviceIdentity`] that was resolved from the verified client certificate.
//!    There is no code path that builds an identity from a header, a query
//!    parameter or a body field.

use crate::db::Database;
use crate::error::Error;
use crate::identity::DeviceIdentity;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use http_body_util::BodyExt;
use serde::Serialize;
use std::sync::Arc;

/// The verified certificate fingerprint, put into the request by the TLS layer.
///
/// A newtype rather than a bare `String` so it cannot be confused with a
/// client-supplied value.
#[derive(Debug, Clone)]
pub struct ClientFingerprint(pub String);

#[derive(Clone)]
pub struct AppState {
    pub database: Database,
    /// Counts identity-resolution attempts against the database.
    ///
    /// It exists so a test can prove a negative: that an oversized request never
    /// reaches the resolver. A status-code assertion alone cannot show that, because
    /// 413 and "the resolver failed and we answered 500" look different only by luck.
    pub identity_lookups: Arc<std::sync::atomic::AtomicUsize>,
    /// Per-identity budgets for the reachable endpoints. See `ratelimit` for what this
    /// does and does not cover.
    pub limits: crate::ratelimit::Limits,
}

/// `429` with a `Retry-After` header, as the contract promises for the limited routes.
pub fn too_many_requests(retry_after: std::time::Duration) -> Response {
    let seconds = retry_after.as_secs().max(1);
    let mut problem = Problem::new("rate-limited", "Too many requests", 429)
        .with_detail("This caller exceeded its budget for this route. Retry later.")
        .into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&seconds.to_string()) {
        problem
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    problem
}

impl AppState {
    /// State with a fresh counter. Production uses this too - the counter is one
    /// atomic increment per request and costs nothing measurable.
    pub fn new(database: Database) -> Self {
        Self {
            database,
            identity_lookups: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            limits: crate::ratelimit::Limits::production(),
        }
    }

    pub fn lookups(&self) -> usize {
        self.identity_lookups
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// RFC 9457 problem document. Field names are the registered ones.
#[derive(Debug, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl Problem {
    pub fn new(kind: &str, title: &str, status: u16) -> Self {
        Self {
            kind: format!("https://mendicant-bias.invalid/problems/{kind}"),
            title: title.to_string(),
            status,
            detail: None,
            instance: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn missing_certificate() -> Self {
        Self::new(
            "missing-client-certificate",
            "Client certificate required",
            401,
        )
        .with_detail("This endpoint requires a client certificate issued by the operator CA.")
    }

    pub fn unknown_certificate() -> Self {
        Self::new("unknown-certificate", "Certificate is not registered", 403).with_detail(
            "The certificate is valid but no active device is bound to its fingerprint.",
        )
    }

    pub fn not_found() -> Self {
        Self::new("not-found", "Resource not found", 404)
    }

    pub fn payload_too_large(limit: usize) -> Self {
        Self::new("payload-too-large", "Request body too large", 413)
            .with_detail(format!("The request body must not exceed {limit} bytes."))
    }

    pub fn internal() -> Self {
        // Deliberately vague: an internal error must not describe the schema, the
        // query or the payload to the caller.
        Self::new("internal-error", "Internal error", 500)
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new("bad-request", "Invalid request", 400).with_detail(detail)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(self),
        )
            .into_response()
    }
}

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        match error {
            Error::MissingTenantContext => Problem::internal(),
            Error::NotFound => Problem::not_found(),
            Error::Forbidden(detail) => {
                Problem::new("forbidden", "Forbidden", 403).with_detail(detail)
            }
            Error::Validation(detail) => Problem::bad_request(detail),
            // Never echo a database error to the caller.
            Error::Database(_) | Error::Conflict(_) => Problem::internal(),
        }
    }
}

/// An operator identity resolved from a registered admin certificate.
///
/// Separate from [`DeviceIdentity`] on purpose: a device certificate can never act
/// as an operator, and the two resolution tables are disjoint.
#[derive(Debug, Clone)]
pub struct AdminIdentity {
    pub tenant_id: uuid::Uuid,
    pub role: String,
    pub fingerprint: String,
}

impl AdminIdentity {
    /// The value recorded as `set_by` in the consent row and the audit event.
    /// A fingerprint prefix is enough to attribute a change without storing a value
    /// that could be reused as a credential.
    pub fn actor(&self) -> String {
        format!("admin:{}", &self.fingerprint[..16])
    }

    pub fn may_set_consent(&self) -> bool {
        matches!(self.role.as_str(), "consent_admin" | "curator")
    }

    /// Analysts may move a case; curators may approve it. Both are operators.
    pub fn may_work_cases(&self) -> bool {
        matches!(self.role.as_str(), "analyst" | "curator")
    }

    /// Only an operator who administers consent may also admit new devices.
    pub fn may_enroll(&self) -> bool {
        matches!(self.role.as_str(), "consent_admin" | "curator")
    }
}

/// Public read-only feed (slice D). No identity middleware: reading published intelligence
/// is not an action that needs a device. The transport still requires a client certificate
/// because the listener does - opening it to anonymous callers is a deployment decision,
/// not something this router does by itself.
pub fn feed_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/v1/intelligence/records",
            axum::routing::get(crate::intelligence::list),
        )
        .route(
            "/v1/intelligence/records/{record_id}",
            axum::routing::get(crate::intelligence::get),
        )
        // N-7: the feed routes on the mutual-TLS listener had no limiter at all - only the public
        // one did. Same budget, different key: here the certificate identifies the caller.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            rate_limit_feed,
        ))
        .with_state(state)
}

/// Throttle the feed on the mTLS listener, per certificate.
async fn rate_limit_feed(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let key = request
        .extensions()
        .get::<ClientFingerprint>()
        .map(|fingerprint| format!("feed-tls:{}", fingerprint.0))
        .unwrap_or_else(|| "feed-tls:anonymous".to_string());
    match state.limits.feed.check(&key) {
        crate::ratelimit::Decision::Allowed => next.run(request).await,
        crate::ratelimit::Decision::Denied { retry_after } => too_many_requests(retry_after),
    }
}

/// Admin router: operator endpoints, resolved through the admin certificate table.
pub fn admin_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/v1/admin/devices/{device_id}/consents/{category}",
            axum::routing::put(crate::consent::set_device_consent),
        )
        .route(
            "/v1/device-enrollments",
            axum::routing::post(crate::enrollment::create_invitation),
        )
        .route(
            "/v1/admin/devices/{device_id}/revoke",
            axum::routing::post(crate::devices::revoke_device),
        )
        // research: same operator identity, narrower permissions inside the handlers
        .route(
            "/v1/research/cases",
            axum::routing::get(crate::research::list_cases),
        )
        .route(
            "/v1/research/cases/{case_id}",
            axum::routing::get(crate::research::get_case),
        )
        .route(
            "/v1/research/cases/{case_id}/transitions",
            axum::routing::post(crate::research::transition_case),
        )
        .route(
            "/v1/research/cases/{case_id}/approvals",
            axum::routing::post(crate::research::record_approval),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_admin_identity,
        ))
        // outermost: every admin mutation route accepts a body
        .layer(axum::middleware::from_fn(enforce_body_limit))
        .with_state(state)
}

/// Middleware: resolve the verified certificate against the admin table.
///
/// A certificate that resolved as a *device* is not consulted here; a fingerprint
/// must be registered as an admin certificate to pass.
async fn require_admin_identity(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(fingerprint) = request
        .extensions()
        .get::<ClientFingerprint>()
        .map(|value| value.0.clone())
    else {
        return Problem::missing_certificate().into_response();
    };

    state
        .identity_lookups
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    match state.database.resolve_admin(&fingerprint).await {
        Ok(Some((tenant_id, role))) => {
            let identity = AdminIdentity {
                tenant_id,
                role: role.clone(),
                fingerprint,
            };
            // The middleware only establishes *that* this is an operator. Which
            // operator may do what is decided by each handler, because the rules
            // differ per endpoint and a single global check would either be too
            // broad or lock out a legitimate role.
            if !identity.may_set_consent() && !identity.may_work_cases() {
                return Problem::new("insufficient-role", "Insufficient role", 403)
                    .with_detail("This certificate has no operator permission.")
                    .into_response();
            }
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Ok(None) => Problem::new("unknown-certificate", "Certificate is not registered", 403)
            .with_detail("No active admin certificate matches this fingerprint.")
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// Enforce the request-body limit at the outermost boundary, for **every** route
/// that can carry a body, before any identity resolution runs.
///
/// Why this is not just `DefaultBodyLimit`: that limit applies when the handler
/// extracts the body. By then the identity middleware has already resolved the
/// certificate fingerprint against the database. The review was right that this
/// ordering matters - an unauthenticated caller with an oversized body would buy
/// database lookups before being refused.
///
/// Why this is not just a `Content-Length` check: a chunked request has no declared
/// length. The body is therefore collected through `Limited`, which stops at
/// `MAX_BODY_BYTES` and errors instead of growing. The buffer is bounded by that same
/// constant, so no unbounded buffering can happen, and the buffered copy is handed to
/// the next layer unchanged.
///
/// Order: declared length (cheap refusal) -> bounded collection (the real gate).
async fn enforce_body_limit(request: Request, next: Next) -> Response {
    let limit = crate::incidents::MAX_BODY_BYTES;

    // Fast path: a declared length over the limit is refused without touching the body.
    if let Some(declared) = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
    {
        if declared > limit {
            return Problem::payload_too_large(limit).into_response();
        }
    }

    // Slow path: collect the body through a hard bound. A chunked body that exceeds
    // the limit fails here, before identity resolution and before any handler runs.
    let (parts, body) = request.into_parts();
    let collected = match http_body_util::Limited::new(body, limit).collect().await {
        Ok(collected) => collected,
        Err(_) => return Problem::payload_too_large(limit).into_response(),
    };

    let request = Request::from_parts(parts, axum::body::Body::from(collected.to_bytes()));
    next.run(request).await
}

/// Enrollment router.
///
/// These endpoints deliberately accept a certificate that is **not yet registered** -
/// that is the entire point of enrolling. The only thing checked is that a verified
/// certificate is present; the fingerprint is then used as the identity being bound.
///
/// This is the one place where an unknown certificate may act. It can do exactly
/// three things: claim an invitation, complete one, and nothing else. No `/v1/*`
/// endpoint is reachable from here.
pub fn enrollment_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/v1/device-enrollments/claim",
            axum::routing::post(crate::enrollment::claim),
        )
        .route(
            "/v1/device-enrollments/complete",
            axum::routing::post(crate::enrollment::complete),
        )
        .layer(axum::middleware::from_fn(require_certificate_only))
        // outermost: claim and complete both carry a body
        .layer(axum::middleware::from_fn(enforce_body_limit))
        .with_state(state)
}

/// Middleware: require a verified certificate fingerprint, resolve nothing.
async fn require_certificate_only(request: Request, next: Next) -> Response {
    if request.extensions().get::<ClientFingerprint>().is_none() {
        return Problem::missing_certificate().into_response();
    }
    next.run(request).await
}

/// Router for the unauthenticated surface (liveness only).
pub fn health_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"status": "ok"}))
}

/// Router for endpoints that require a registered device certificate.
///
/// The identity middleware runs first; a handler only ever sees a request that
/// already carries a [`DeviceIdentity`] in its extensions.
pub fn device_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/devices/me", get(current_device))
        // The extractor reads the raw body with an explicit cap, so the size check
        // happens before any JSON parsing. DefaultBodyLimit is the outer fence.
        .route("/v1/incidents", post(crate::incidents::submit_incident))
        .route(
            "/v1/devices/me/consents",
            get(crate::consent::list_own_consents),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::incidents::MAX_BODY_BYTES,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_device_identity,
        ))
        // Outermost: in axum the *last* layer added runs first. The size has to be
        // settled before identity resolution queries the database, otherwise an
        // unauthenticated caller with a huge Content-Length buys lookups for free.
        .layer(axum::middleware::from_fn(enforce_body_limit))
        .with_state(state)
}

/// Middleware: turn the fingerprint the TLS stack verified into a device identity.
///
/// `Fingerprint` is inserted into the request extensions by the connection layer
/// (`serve`), never by the client. A request that reaches this middleware without
/// one is treated as unauthenticated.
async fn require_device_identity(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(fingerprint) = request
        .extensions()
        .get::<ClientFingerprint>()
        .map(|value| value.0.clone())
    else {
        return Problem::missing_certificate().into_response();
    };

    // N-1: the throttle belongs *before* the lookup, not after it. Until now a flood cost one
    // database round trip per request before the limiter in the handler ever ran, which made the
    // limiter a rate limiter for work already done. The fingerprint is available here - it comes
    // from the TLS handshake - so the budget can be spent before anything is queried.
    if let crate::ratelimit::Decision::Denied { retry_after } =
        state.limits.intake.check(&format!("ident:{fingerprint}"))
    {
        return too_many_requests(retry_after);
    }

    state
        .identity_lookups
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    match DeviceIdentity::resolve(&state.database, &fingerprint).await {
        Ok(Some(identity)) => {
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Ok(None) => Problem::unknown_certificate().into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn current_device(Extension(identity): Extension<DeviceIdentity>) -> impl IntoResponse {
    Json(serde_json::json!({
        "device_id": identity.device_id,
        "tenant_id": identity.tenant_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_documents_use_the_registered_field_names() {
        let problem = Problem::unknown_certificate();
        let json = serde_json::to_value(&problem).expect("serialize");
        assert!(json.get("type").is_some(), "type is the RFC field name");
        assert!(json.get("title").is_some());
        assert_eq!(json["status"], 403);
        assert!(json["type"].as_str().expect("type").starts_with("https://"));
    }

    #[test]
    fn internal_errors_do_not_leak_details() {
        let problem = Problem::from(Error::Database("sqlstate 42P01".to_string()));
        assert_eq!(problem.status, 500);
        assert_eq!(problem.detail, None, "a database error must not be echoed");
    }

    #[test]
    fn validation_errors_are_client_errors() {
        let problem = Problem::from(Error::Validation("category unknown".to_string()));
        assert_eq!(problem.status, 400);
        assert_eq!(problem.detail.as_deref(), Some("category unknown"));
    }

    #[test]
    fn payload_limit_names_the_limit() {
        let problem = Problem::payload_too_large(65_536);
        assert_eq!(problem.status, 413);
        assert!(problem
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("65536"));
    }
}
