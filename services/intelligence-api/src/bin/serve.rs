//! TLS front end plus a separate management listener.
//!
//! Two listeners, on purpose:
//!
//! * **API** (default `127.0.0.1:8443`): mTLS required. rustls rejects a connection
//!   without a certificate from the operator CA during the handshake, so `/healthz`
//!   could never be reachable there without a certificate - which is why it does not
//!   live there.
//! * **Management** (default `127.0.0.1:8082`): plain HTTP, loopback only, one
//!   endpoint that answers "alive" and nothing else - no device, tenant, version or
//!   configuration detail for someone who can reach the port.
//!
//! Lifetime limits, per the review:
//! * a connection is closed after at most 15 minutes, forcing a new handshake;
//! * a single request is abandoned after 30 seconds.
//!
//! There is no connection registry: a device revocation takes effect on the next
//! request because identity is re-resolved from the database every time. A request
//! already running finishes within the 30-second bound - that is the documented
//! residual window.

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use intelligence_api::db::Database;
use intelligence_api::http::{
    admin_router, device_router, enrollment_router, feed_router, health_router, AppState,
    ClientFingerprint,
};
use intelligence_api::identity::fingerprint_of_der;
use intelligence_api::public;
use intelligence_api::tls;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// A connection never lives longer than this, so a revoked certificate cannot ride
/// an established session indefinitely.
const CONNECTION_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// A single request is abandoned after this; also the maximum time an
/// already-authorized request can keep running after a revocation.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an anonymous peer may take to finish the TLS handshake.
///
/// The mTLS path relies on the connection lifetime to bound this; on a public port a peer can
/// open a socket and send nothing, which costs a task and a file descriptor until the OS gives
/// up. Ten seconds is generous for a handshake and short enough to bound a flood.
const PUBLIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of anonymous connections served at the same time.
///
/// Without it the listener accepts until the process runs out of descriptors - the one
/// resource an anonymous caller can exhaust on purpose. Above this number a peer waits, and
/// because of the handshake timeout the queue drains instead of filling.
const PUBLIC_MAX_CONNECTIONS: usize = 256;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url =
        std::env::var("MB_DATABASE_URL").map_err(|_| "MB_DATABASE_URL is not set")?;
    let api_bind = std::env::var("MB_BIND").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
    let management_bind =
        std::env::var("MB_MANAGEMENT_BIND").unwrap_or_else(|_| "127.0.0.1:8082".to_string());
    let cert = std::env::var("MB_TLS_CERT").map_err(|_| "MB_TLS_CERT is not set")?;
    let key = std::env::var("MB_TLS_KEY").map_err(|_| "MB_TLS_KEY is not set")?;
    let ca_bundle = std::env::var("MB_CA_BUNDLE").map_err(|_| "MB_CA_BUNDLE is not set")?;

    if !is_loopback(&management_bind) {
        // A management port on a public interface hands liveness information to
        // anyone. Refuse instead of silently exposing it.
        return Err(format!(
            "MB_MANAGEMENT_BIND must be a loopback address, got {management_bind}"
        )
        .into());
    }

    // ------------------------------------------------------------ revocation
    // OCSP is not implemented. Refusing to start is the only honest answer: a service that
    // accepts an OCSP URL and ignores it looks like it checks revocation and does not.
    if std::env::var("MB_OCSP_URL").is_ok() {
        return Err(
            "MB_OCSP_URL is set, but OCSP is not implemented in this build. \
                    Publish a CRL and set MB_CRL_PATH instead. A half-implemented OCSP \
                    would look like a revocation check without being one."
                .to_string()
                .into(),
        );
    }

    let revocation = match std::env::var("MB_CRL_PATH") {
        Ok(path) => {
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("cannot read MB_CRL_PATH {path}: {error}"))?;
            // Verified against the first certificate of the configured CA bundle: that is
            // the issuer the client chains are validated against.
            // Every CA of the bundle: the list is verified against its issuer, which may be
            // any of them (rotation, separate server and client CAs).
            let issuers = tls::ca_ders(&ca_bundle)?;
            let now = intelligence_api::revocation::unix_now();
            let list = intelligence_api::revocation::RevocationList::parse_any(
                &bytes,
                &issuers,
                now,
                std::path::PathBuf::from(&path),
            )
            .map_err(|error| format!("MB_CRL_PATH {path}: {error}"))?;
            if list.is_empty() {
                eprintln!("note: the CRL at {path} lists no revoked certificates");
            } else {
                eprintln!("CRL loaded from {path}: {} revoked serial(s)", list.len());
            }
            Some(std::sync::Arc::new(
                intelligence_api::revocation::RevocationChecker::new(list, issuers),
            ))
        }
        Err(_) => None,
    };

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config_with_revocation(
        tls::load_ca_bundle(&ca_bundle)?,
        &cert,
        &key,
        revocation,
    )?));

    // ------------------------------------------------------------ public listener
    // Off by default. Without MB_FEED_BIND there is no port and no surface.
    let feed_bind = std::env::var("MB_FEED_BIND").ok();
    let feed_acceptor = match &feed_bind {
        Some(bind) => {
            let allow_wildcard = std::env::var("MB_FEED_ALLOW_WILDCARD")
                .map(|value| value == "1" || value == "true")
                .unwrap_or(false);
            let address = public::check_bind(bind, allow_wildcard)?;
            if allow_wildcard && address.ip().is_unspecified() {
                eprintln!(
                    "warning: the public feed listens on {address} - reachable from every \
                     interface and requiring no client certificate"
                );
            }
            Some((
                address,
                tokio_rustls::TlsAcceptor::from(Arc::new(tls::public_server_config(&cert, &key)?)),
            ))
        }
        None => None,
    };

    let database = Database::connect(&database_url, 8)?;
    let state = Arc::new(AppState::new(database));

    // ------------------------------------------------------------ public loop
    if let Some((address, public_acceptor)) = feed_acceptor {
        let feed_app = intelligence_api::public::public_router(state.clone());
        let listener = TcpListener::bind(address).await?;
        eprintln!(
            "public feed on https://{address} (no client certificate, max {PUBLIC_MAX_CONNECTIONS} \
             concurrent, {PUBLIC_HANDSHAKE_TIMEOUT:?} handshake timeout)"
        );
        // The one resource an anonymous caller can exhaust on purpose.
        let permits = Arc::new(tokio::sync::Semaphore::new(PUBLIC_MAX_CONNECTIONS));
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    // The semaphore is closed; the listener is shutting down.
                    return;
                };
                let acceptor = public_acceptor.clone();
                let app = feed_app.clone();
                tokio::spawn(async move {
                    let _permit = permit;

                    // A handshake that does not finish in time is closed. Without this a peer
                    // can hold a slot by sending half a hello forever.
                    let tls_stream = match tokio::time::timeout(
                        PUBLIC_HANDSHAKE_TIMEOUT,
                        acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        // An anonymous handshake failing is normal traffic, not an event.
                        _ => return,
                    };

                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let service = hyper_util::service::TowerToHyperService::new(
                        app.layer(axum::Extension(public::PeerAddress(peer.ip().to_string()))),
                    );
                    // The builder is a temporary; binding it first keeps the connection
                    // borrow alive for the timeout below.
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let connection = builder.serve_connection(io, service);

                    // Same two bounds the mTLS path has: a request may not run forever, and a
                    // connection is closed after fifteen minutes. A keep-alive connection held
                    // open by an anonymous peer is cheap for them and costs a slot here.
                    let _ = tokio::time::timeout(CONNECTION_LIFETIME, connection).await;
                });
            }
        });
    }

    // ------------------------------------------------------------ management
    let management_app = health_router(state.clone());
    let management_listener = TcpListener::bind(&management_bind).await?;
    println!("management on http://{management_bind}/healthz (loopback only)");
    tokio::spawn(async move {
        loop {
            let (stream, _) = match management_listener.accept().await {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            let app = management_app.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request| {
                    let app = app.clone();
                    async move {
                        let response = tower::ServiceExt::oneshot(app, request)
                            .await
                            .unwrap_or_else(|_| internal_error());
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                let _ = tokio::time::timeout(
                    CONNECTION_LIFETIME,
                    ConnectionBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service),
                )
                .await;
            });
        }
    });

    // ------------------------------------------------------------ API (mTLS)
    // No /healthz here: the API listener is mTLS-only, and a liveness endpoint that
    // requires a client certificate is useless to a supervisor. Management lives on
    // its own loopback listener.
    // All three operator/device surfaces, on the same mTLS listener. Missing one here
    // means the endpoints exist and are unreachable - which is exactly what happened
    // before this fix: enrollment and admin were built but never mounted.
    let app = device_router(state.clone())
        .merge(enrollment_router(state.clone()))
        .merge(admin_router(state.clone()))
        // The read-only public feed (slice D). Mounted for the same reason as the others:
        // an endpoint that is built but never mounted exists and is unreachable.
        .merge(feed_router(state));
    let listener = TcpListener::bind(&api_bind).await?;
    println!("api on https://{api_bind} (client certificate required)");

    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            // A failed handshake is expected traffic: no certificate, wrong CA, an
            // expired certificate. Log the peer only.
            let tls_stream = match acceptor.accept(stream).await {
                Ok(stream) => stream,
                Err(_) => {
                    eprintln!("tls handshake rejected for {peer}");
                    return;
                }
            };

            // Fingerprint of the certificate rustls verified. No header, no query
            // parameter, no body field is consulted anywhere in this path.
            let fingerprint = {
                let (_, connection) = tls_stream.get_ref();
                connection
                    .peer_certificates()
                    .and_then(|certificates| certificates.first())
                    .map(|certificate| fingerprint_of_der(certificate.as_ref()))
            };

            let service = hyper::service::service_fn(move |mut request| {
                let app = app.clone();
                let fingerprint = fingerprint.clone();
                async move {
                    if let Some(fingerprint) = fingerprint {
                        request
                            .extensions_mut()
                            .insert(ClientFingerprint(fingerprint));
                    }
                    let response = match tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        tower::ServiceExt::oneshot(app, request),
                    )
                    .await
                    {
                        Ok(Ok(response)) => response,
                        // timed out or the service failed: answer opaquely
                        _ => internal_error(),
                    };
                    Ok::<_, std::convert::Infallible>(response)
                }
            });

            let _ = tokio::time::timeout(
                CONNECTION_LIFETIME,
                ConnectionBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls_stream), service),
            )
            .await;
        });
    }
}

fn internal_error() -> hyper::Response<axum::body::Body> {
    // Never describe an internal failure to the caller.
    axum::response::IntoResponse::into_response(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

/// Accept only loopback literals; a hostname could resolve anywhere.
fn is_loopback(bind: &str) -> bool {
    let host = bind.rsplit_once(':').map(|(host, _)| host).unwrap_or(bind);
    matches!(host, "127.0.0.1" | "::1" | "[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_are_accepted_for_management() {
        assert!(is_loopback("127.0.0.1:8082"));
        assert!(is_loopback("[::1]:8082"));
        assert!(!is_loopback("0.0.0.0:8082"));
        assert!(!is_loopback("192.168.1.5:8082"));
        assert!(!is_loopback("example.invalid:8082"));
    }
}
