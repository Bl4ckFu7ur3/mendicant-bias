//! Real TLS handshakes against a throwaway CA.
//!
//! Asserts the property the entire identity model rests on: a connection without a
//! certificate signed by the operator's CA does not complete, and a completed
//! connection yields the fingerprint of the certificate rustls verified.
//!
//! Nothing here touches real key material. The CA, the server certificate and the
//! client certificates are generated per run and only ever exist in the temp dir.

use intelligence_api::identity::{fingerprint_of_der, is_sha256_hex};
use intelligence_api::tls;
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

struct TestPki {
    ca: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn new() -> Self {
        let key = KeyPair::generate().expect("ca key");
        let mut params =
            CertificateParams::new(vec!["mendicant-test-ca".to_string()]).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "mendicant-test-ca");
        let ca = params.self_signed(&key).expect("ca");
        Self { ca, ca_key: key }
    }

    fn issue_server(&self) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().expect("server key");
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "localhost".try_into().expect("dns name"),
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let cert = params
            .signed_by(&key, &self.ca, &self.ca_key)
            .expect("sign server");
        (cert, key)
    }

    fn issue_client(&self, name: &str) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().expect("client key");
        let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = params
            .signed_by(&key, &self.ca, &self.ca_key)
            .expect("sign client");
        (cert, key)
    }
}

/// Deliberately expired client certificate (valid 2020, server checks "now").
fn issue_expired_client(pki: &TestPki) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().expect("client key");
    let mut params = CertificateParams::new(vec!["expired".to_string()]).expect("params");
    params
        .distinguished_name
        .push(DnType::CommonName, "expired");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2021, 1, 1);
    let cert = params
        .signed_by(&key, &pki.ca, &pki.ca_key)
        .expect("sign expired");
    (cert, key)
}

fn temp_file(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("mb-{}-{}", uuid::Uuid::new_v4(), name));
    std::fs::write(&path, contents).expect("write temp file");
    path
}

/// Build the server configuration exactly the way `main` does: CA bundle from disk.
fn server_config(pki: &TestPki) -> Arc<ServerConfig> {
    let (server_cert, server_key) = pki.issue_server();
    let ca_path = temp_file("ca.pem", &pki.ca.pem());
    let cert_path = temp_file("server.pem", &server_cert.pem());
    let key_path = temp_file("server.key", &server_key.serialize_pem());

    let ca = tls::load_ca_bundle(ca_path.to_str().expect("path")).expect("ca bundle");
    Arc::new(
        tls::server_config(
            ca,
            cert_path.to_str().expect("path"),
            key_path.to_str().expect("path"),
        )
        .expect("server config"),
    )
}

fn client_config(
    pki: &TestPki,
    client_cert: Option<(rcgen::Certificate, KeyPair)>,
) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.der().clone()).expect("trust ca");
    // explicit provider, same reason as in src/tls.rs
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots);
    match client_cert {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
                ),
            )
            .expect("client auth"),
        None => builder.with_no_client_auth(),
    }
}

/// Start a listener, complete one handshake, return the fingerprint the server saw.
async fn one_handshake(config: Arc<ServerConfig>, client: ClientConfig) -> (bool, Option<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let acceptor = tokio_rustls::TlsAcceptor::from(config);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.ok()?;
        let tls_stream = acceptor.accept(stream).await.ok()?;
        let (_, connection) = tls_stream.get_ref();
        connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(|certificate| fingerprint_of_der(certificate.as_ref()))
    });

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from("localhost").expect("name");
    let connect = async {
        let stream = TcpStream::connect(address).await.ok()?;
        connector.connect(name, stream).await.ok()
    };
    let client_ok = tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .unwrap_or(None)
        .is_some();

    let fingerprint = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .ok()
        .and_then(|joined| joined.ok())
        .flatten();

    (client_ok, fingerprint)
}

#[tokio::test]
async fn a_ca_signed_client_certificate_completes_the_handshake() {
    let pki = TestPki::new();
    let (client_ok, fingerprint) = one_handshake(
        server_config(&pki),
        client_config(&pki, Some(pki.issue_client("ok"))),
    )
    .await;

    assert!(
        client_ok,
        "handshake with a CA-signed client certificate must succeed"
    );
    let fingerprint = fingerprint.expect("the server must see a certificate");
    assert!(
        is_sha256_hex(&fingerprint),
        "server fingerprint is not a SHA-256 hex digest: {fingerprint}"
    );
}

#[tokio::test]
async fn a_certificate_from_another_ca_is_refused() {
    let server_pki = TestPki::new();
    let attacker_pki = TestPki::new(); // its own CA, not in the operator's bundle

    let (client_ok, fingerprint) = one_handshake(
        server_config(&server_pki),
        client_config(&attacker_pki, Some(attacker_pki.issue_client("attacker"))),
    )
    .await;

    assert!(
        !client_ok || fingerprint.is_none(),
        "a certificate from a foreign CA must not establish an identity (client_ok={client_ok})"
    );
}

#[tokio::test]
async fn an_expired_client_certificate_is_refused() {
    let pki = TestPki::new();
    let (client_ok, fingerprint) = one_handshake(
        server_config(&pki),
        client_config(&pki, Some(issue_expired_client(&pki))),
    )
    .await;

    assert!(
        !client_ok || fingerprint.is_none(),
        "an expired certificate must not establish an identity (client_ok={client_ok})"
    );
}

#[tokio::test]
async fn a_connection_without_any_client_certificate_is_refused() {
    let pki = TestPki::new();
    let (client_ok, fingerprint) =
        one_handshake(server_config(&pki), client_config(&pki, None)).await;

    assert!(
        !client_ok || fingerprint.is_none(),
        "a client without a certificate must not establish an identity (client_ok={client_ok})"
    );
}
