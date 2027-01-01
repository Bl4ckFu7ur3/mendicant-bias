//! Minimal mutual-TLS handshake, to answer one question outside the service's code.
//!
//! The service disables session resumption because I could not determine whether a resumed
//! handshake still calls the client-certificate verifier. My test harness reported a completed
//! handshake while the verifier was never reached, and I could not tell whether that was the
//! harness or rustls.
//!
//! This file removes the harness from the equation: no `CrlCheckingVerifier`, no service
//! types, no revocation, no counting wrapper around anything - just rustls, a client-auth
//! configuration, and a verifier that prints when it is called. If it prints, my harness was
//! at fault. If it does not, the library is doing something I have not understood.
//!
//!   cargo run --example mtls_minimal
//!
//! It is an example, not a test: it is meant to be read and run when the question comes back.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};

/// The only thing this verifier does: say when it was called.
#[derive(Debug)]
struct CountingVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    calls: Arc<AtomicUsize>,
}

impl ClientCertVerifier for CountingVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        println!(
            "  >>> verify_client_cert called ({} bytes of certificate)",
            end_entity.as_ref().len()
        );
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }
}

fn key_pair() -> KeyPair {
    KeyPair::generate().expect("key pair")
}

fn ca() -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "minimal-ca");
    params.distinguished_name = dn;
    let key = key_pair();
    let cert = params.self_signed(&key).expect("CA");
    (cert, key)
}

fn leaf(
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
        params.subject_alt_names = vec![SanType::DnsName("localhost".try_into().expect("dns"))];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    } else {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    }
    let key = key_pair();
    let cert = params.signed_by(&key, ca, ca_key).expect("leaf");
    (cert, key)
}

fn main() {
    let (ca_cert, ca_key) = ca();
    let (server_cert, server_key) = leaf(&ca_cert, &ca_key, "localhost", true);
    let (client_cert, client_key) = leaf(&ca_cert, &ca_key, "device", false);

    let ca_der: CertificateDer<'static> = ca_cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut server_roots = rustls::RootCertStore::empty();
    server_roots
        .add(ca_der.clone())
        .expect("server trusts the CA");

    let inner = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(server_roots),
        provider.clone(),
    )
    .build()
    .expect("client verifier");

    println!(
        "inner verifier: offer_client_auth={} mandatory={} hints={}",
        inner.offer_client_auth(),
        inner.client_auth_mandatory(),
        inner.root_hint_subjects().len()
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let verifier = Arc::new(CountingVerifier {
        inner,
        calls: calls.clone(),
    });

    let mut server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("server config");
    // The same hardening the service applies. Set to false to see the difference.
    let disable_resumption = std::env::args().any(|arg| arg == "--no-resumption");
    if disable_resumption {
        server_config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        println!("resumption: disabled");
    } else {
        println!("resumption: default");
    }

    let mut client_roots = rustls::RootCertStore::empty();
    client_roots.add(ca_der).expect("client trusts the CA");
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(client_roots)
        .with_client_auth_cert(
            vec![client_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        )
        .expect("client config");
    client_config.resumption = rustls::client::Resumption::in_memory_sessions(8);
    let client_config = Arc::new(client_config);

    let run = |attempt: usize| -> usize {
        println!("\n--- handshake {attempt} ---");
        let mut client = rustls::ClientConnection::new(
            client_config.clone(),
            "localhost".try_into().expect("dns"),
        )
        .expect("client conn");
        let mut server =
            rustls::ServerConnection::new(Arc::new(server_config.clone())).expect("server conn");

        // Pump until nothing moves. The loop deliberately does not stop at
        // `!is_handshaking()`: with TLS 1.3 the client certificate arrives after the server's
        // Finished, so the server can look done while the certificate is still in flight.
        for round in 0..24 {
            let mut moved = false;

            while client.wants_write() {
                let mut buffer = Vec::new();
                client.write_tls(&mut buffer).expect("client write_tls");
                if !buffer.is_empty() {
                    server
                        .read_tls(&mut buffer.as_slice())
                        .expect("server read_tls");
                    moved = true;
                }
            }
            while server.wants_write() {
                let mut buffer = Vec::new();
                server.write_tls(&mut buffer).expect("server write_tls");
                if !buffer.is_empty() {
                    client
                        .read_tls(&mut buffer.as_slice())
                        .expect("client read_tls");
                    moved = true;
                }
            }

            let client_state = client.process_new_packets();
            let server_state = server.process_new_packets();
            if let Err(error) = &client_state {
                eprintln!("client process error: {error}");
            }
            if let Err(error) = &server_state {
                eprintln!("server process error: {error}");
            }

            println!(
                "  round {round}: moved={moved} client_hs={} server_hs={} calls={}",
                client.is_handshaking(),
                server.is_handshaking(),
                calls.load(Ordering::SeqCst)
            );

            if !moved
                && !client.is_handshaking()
                && !server.is_handshaking()
                && !client.wants_write()
                && !server.wants_write()
            {
                break;
            }
        }

        println!(
            "  negotiiated: {:?}, client sees {} peer certificate(s)",
            client.protocol_version(),
            client
                .peer_certificates()
                .map(|certs| certs.len())
                .unwrap_or(0)
        );
        calls.load(Ordering::SeqCst)
    };

    let after_first = run(1);
    let after_second = run(2);

    println!("\n=== result ===");
    println!("verifier calls after handshake 1: {after_first}");
    println!("verifier calls after handshake 2: {after_second}");
    if after_first == 0 {
        println!("ANSWER: the verifier is never called - this configuration does not request a client certificate.");
    } else if after_second == after_first {
        println!(
            "ANSWER: the second handshake was resumed and the certificate was NOT verified again."
        );
    } else {
        println!("ANSWER: the certificate is verified on every handshake, resumption or not.");
    }
}
