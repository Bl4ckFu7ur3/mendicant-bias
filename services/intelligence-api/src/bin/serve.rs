//! TLS front end.
//!
//! The service terminates TLS itself, so the client certificate is verified by this
//! process rather than by a proxy whose word we would have to take (ADR-0011).
//!
//! Run:
//!   MB_BIND=127.0.0.1:8443 MB_DATABASE_URL=postgres://…
//!   MB_TLS_CERT=server.pem MB_TLS_KEY=server.key MB_CA_BUNDLE=ca.pem
//!   cargo run --bin serve

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use intelligence_api::db::Database;
use intelligence_api::http::{device_router, health_router, AppState, ClientFingerprint};
use intelligence_api::identity::fingerprint_of_der;
use intelligence_api::tls;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url =
        std::env::var("MB_DATABASE_URL").map_err(|_| "MB_DATABASE_URL is not set")?;
    let bind = std::env::var("MB_BIND").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
    let cert = std::env::var("MB_TLS_CERT").map_err(|_| "MB_TLS_CERT is not set")?;
    let key = std::env::var("MB_TLS_KEY").map_err(|_| "MB_TLS_KEY is not set")?;
    let ca_bundle = std::env::var("MB_CA_BUNDLE").map_err(|_| "MB_CA_BUNDLE is not set")?;

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(
        tls::load_ca_bundle(&ca_bundle)?,
        &cert,
        &key,
    )?));

    let database = Database::connect(&database_url, 8)?;
    let state = Arc::new(AppState { database });
    // Both routers sit behind the same mTLS listener: a plaintext listener would be
    // a second, weaker door for the same data.
    let app = health_router(state.clone()).merge(device_router(state));

    let listener = TcpListener::bind(&bind).await?;
    println!("listening on https://{bind}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            // A failed handshake is expected traffic: no certificate, wrong CA, an
            // expired certificate. Log the peer only - the error can carry
            // certificate contents.
            let tls_stream = match acceptor.accept(stream).await {
                Ok(stream) => stream,
                Err(_) => {
                    eprintln!("tls handshake rejected for {peer}");
                    return;
                }
            };

            // The fingerprint of the certificate rustls verified. No header, no
            // query parameter, no body field is consulted anywhere in this path.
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
                    let response = tower::ServiceExt::oneshot(app, request)
                        .await
                        .unwrap_or_else(|_| {
                            // Never describe an internal failure to the caller.
                            let mut response = axum::response::IntoResponse::into_response(
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            );
                            *response.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                            response
                        });
                    Ok::<_, std::convert::Infallible>(response)
                }
            });

            let _ = ConnectionBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), service)
                .await;
        });
    }
}
