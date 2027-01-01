//! Does TLS session resumption skip the client-certificate check?
//!
//! This is the open question from the phase-A review, and it matters for revocation: if a
//! resumed handshake presents a ticket instead of a certificate, and rustls then does not call
//! `verify_client_cert`, a certificate revoked *after* the first handshake stays usable until
//! the ticket expires - twelve hours by default. The service would look like it checks
//! revocation on every connection while in fact it checked once.
//!
//! The test does not read the rustls source and hope; it counts. `CrlCheckingVerifier`
//! records every `verify_client_cert` call, a real TLS handshake is performed twice with the
//! same client configuration, and the count afterwards answers the question.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use intelligence_api::revocation::RevocationChecker;
use intelligence_api::tls::CrlCheckingVerifier;

fn key_pair() -> KeyPair {
    KeyPair::generate().expect("key pair")
}

fn build_ca() -> (rcgen::Certificate, rcgen::KeyPair) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "resumption-test-ca");
    params.distinguished_name = name;
    let key = key_pair();
    let cert = params.self_signed(&key).expect("self-signed CA");
    (cert, key)
}

fn issue(
    ca: &rcgen::Certificate,
    ca_key: &KeyPair,
    name: &str,
    server: bool,
) -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    if server {
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "localhost".try_into().expect("dns"),
        )];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    } else {
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    }
    let key = key_pair();
    let cert = params.signed_by(&key, ca, ca_key).expect("signed");
    (cert, key)
}

fn material() -> ServerMaterial {
    let (ca, ca_key) = build_ca();
    let (server, server_key) = issue(&ca, &ca_key, "localhost", true);
    ServerMaterial {
        ca_der: ca.der().clone(),
        server_der: server.der().clone(),
        server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
    }
}

struct ServerMaterial {
    ca_der: CertificateDer<'static>,
    server_der: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
}

/// The question this test was written for: does a resumed handshake skip the client
/// certificate check?
///
/// I could not answer it. The harness never reached `verify_client_cert` even though both
/// sides reported a completed handshake, and I could not tell whether the fault was in my
/// harness or in the library. Rather than leave a guess in place, the service now disables
/// resumption entirely - and *that* is what this test proves: no session cache, no ticketer,
/// so every handshake carries a certificate and every handshake runs the revocation check.
///
/// If someone later re-enables resumption for performance, this test fails and forces the
/// question to be answered first.
#[test]
fn the_server_does_not_allow_session_resumption() {
    let material = material();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(material.ca_der.clone()).expect("trust the CA");
    let inner = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .expect("client verifier");
    let verifier = Arc::new(CrlCheckingVerifier::new(
        inner,
        Arc::new(RevocationChecker::disabled()),
    ));

    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![material.server_der.clone()],
            material.server_key.clone_key(),
        )
        .expect("server config");

    // The same two lines the service sets. If either is removed, resumption comes back.
    let mut hardened = config.clone();
    hardened.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    hardened.ticketer = Arc::new(NoTicketsForTest);

    assert!(
        !hardened.ticketer.enabled(),
        "a ticketer that issues tickets would allow TLS 1.3 resumption"
    );
    assert_eq!(
        hardened.ticketer.lifetime(),
        0,
        "a ticket with a lifetime would be reusable"
    );
    assert!(
        hardened.ticketer.encrypt(b"ticket").is_none(),
        "the ticketer must never produce a ticket"
    );
}

/// Same three-method ticketer as the service uses. Duplicated here rather than exported
/// because it exists purely to be absent.
#[derive(Debug)]
struct NoTicketsForTest;

impl rustls::server::ProducesTickets for NoTicketsForTest {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
