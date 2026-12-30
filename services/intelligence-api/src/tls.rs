//! TLS/mTLS setup.
//!
//! Everything certificate-related is left to rustls: it validates the chain against
//! the operator's CA bundle, checks validity dates, key usage and the client EKU.
//! This module does not parse a certificate, does not verify a signature and does
//! not implement any crypto - it configures rustls and then reads the fingerprint of
//! the certificate rustls already accepted.
//!
//! Operator CA model (ADR-0011): the operator issues certificates. The service
//! receives a CA bundle and a server certificate/key pair and never sees a CA
//! private key.

use crate::error::{Error, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::io::BufReader;
use std::sync::Arc;

/// Load a PEM bundle containing one or more CA certificates.
pub fn load_ca_bundle(path: &str) -> Result<RootCertStore> {
    let file = std::fs::File::open(path)
        .map_err(|error| Error::Validation(format!("cannot open CA bundle: {error}")))?;
    let certificates: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(file))
            .collect::<std::result::Result<_, _>>()
            .map_err(|error| Error::Validation(format!("cannot read CA bundle: {error}")))?;
    if certificates.is_empty() {
        return Err(Error::Validation(
            "CA bundle contains no certificate; refusing to start without a trust anchor"
                .to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|error| Error::Validation(format!("CA certificate rejected: {error}")))?;
    }
    Ok(roots)
}

/// Build a server configuration that **requires** a client certificate signed by
/// one of the configured CAs.
///
/// `WebPkiClientVerifier::builder(..).build()` rejects a request without a client
/// certificate at the TLS layer, before any HTTP code runs. That is the property
/// that makes the rest of the service able to treat "connected" as "has a
/// certificate from the operator's CA".
pub fn server_config(ca: RootCertStore, cert_path: &str, key_path: &str) -> Result<ServerConfig> {
    // An explicit crypto provider rather than the process-global default: choosing
    // `ring` is a decision of this service, and naming it keeps a dependency change
    // from silently swapping the implementation underneath us.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(ca), provider.clone())
        .build()
        .map_err(|error| Error::Validation(format!("cannot build client verifier: {error}")))?;

    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Validation(format!("tls versions unavailable: {error}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|error| Error::Validation(format!("unsupported server certificate: {error}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = std::fs::File::open(path)
        .map_err(|error| Error::Validation(format!("cannot open certificate: {error}")))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<std::result::Result<_, _>>()
        .map_err(|error| Error::Validation(format!("cannot read certificate: {error}")))?;
    if certs.is_empty() {
        return Err(Error::Validation(
            "no certificate in the PEM file".to_string(),
        ));
    }
    Ok(certs)
}

fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path)
        .map_err(|error| Error::Validation(format!("cannot open private key: {error}")))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .map_err(|error| Error::Validation(format!("cannot read private key: {error}")))?
        .ok_or_else(|| Error::Validation("no private key in the PEM file".to_string()))
}

/// SHA-256 fingerprint of the client certificate the TLS stack verified.
///
/// Returns `None` when the peer presented no certificate. With the verifier above
/// that cannot happen for a completed handshake, but the code does not assume it.
pub fn peer_fingerprint<D>(certificates: Option<&[CertificateDer<'static>]>) -> Option<String>
where
    D: ?Sized,
{
    let leaf = certificates?.first()?;
    Some(crate::identity::fingerprint_of_der(leaf.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    /// A throwaway CA plus one client certificate signed by it. Used only in tests;
    /// no real key material ever enters the repository.
    fn test_ca() -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::new(vec!["test-ca".to_string()]).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let key = KeyPair::generate().expect("key");
        let ca = params.self_signed(&key).expect("ca");
        (ca, key)
    }

    #[test]
    fn ca_bundle_rejects_an_empty_file() {
        let path = std::env::temp_dir().join("mb-empty-ca.pem");
        std::fs::write(&path, "").expect("write");
        let error = load_ca_bundle(path.to_str().expect("path")).expect_err("must fail");
        assert!(matches!(error, Error::Validation(_)));
    }

    #[test]
    fn peer_fingerprint_is_none_without_a_certificate() {
        assert!(peer_fingerprint::<()>(None).is_none());
        assert!(peer_fingerprint::<()>(Some(&[])).is_none());
    }

    #[test]
    fn peer_fingerprint_hashes_the_leaf_certificate() {
        let (ca, _key) = test_ca();
        let leaf = ca.der().to_vec();
        let fingerprint = peer_fingerprint::<()>(Some(&[CertificateDer::from(leaf.clone())]))
            .expect("fingerprint");
        assert_eq!(fingerprint, crate::identity::fingerprint_of_der(&leaf));
        assert!(crate::identity::is_sha256_hex(&fingerprint));
    }
}
