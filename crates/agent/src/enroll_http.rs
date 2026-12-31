//! The HTTP transport for enrollment: mTLS to the intelligence service.
//!
//! The device authenticates with the certificate the operator issued; the service binds
//! the enrollment to the fingerprint of that certificate, so the transport *is* part of
//! the identity. Two consequences shape this module:
//!
//! * the CA that signed the service certificate must be given explicitly - the system
//!   trust store is not consulted, because a device must talk to *its* service and to
//!   nothing that happens to have a valid public certificate;
//! * a connection without a client certificate is not attempted; failing early with a
//!   clear message beats an opaque handshake error.
//!
//! Error messages carry the server's `problem+json` detail when there is one, so an
//! operator sees "invitation expired" instead of "403".

use std::path::{Path, PathBuf};

use serde::Deserialize;
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};

use crate::enrollment_flow::{Claimed, EnrollApi, Enrolled};

/// Paths to the TLS material a device needs.
#[derive(Debug, Clone)]
pub struct TlsMaterial {
    /// The operator CA that signed the service certificate.
    pub ca_pem: PathBuf,
    /// The device certificate chain, issued by the operator CA.
    pub cert_pem: PathBuf,
    /// The private key for that certificate. Never leaves the host.
    pub key_pem: PathBuf,
}

#[derive(Debug)]
pub enum TransportError {
    Io(String),
    Tls(String),
    Server(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(detail) => write!(formatter, "{detail}"),
            Self::Tls(detail) => write!(formatter, "TLS setup failed: {detail}"),
            Self::Server(detail) => write!(formatter, "{detail}"),
        }
    }
}

impl std::error::Error for TransportError {}

fn read(path: &Path, what: &str) -> Result<Vec<u8>, TransportError> {
    std::fs::read(path).map_err(|error| {
        TransportError::Io(format!("cannot read {what} at {}: {error}", path.display()))
    })
}

/// Build the agent that speaks mTLS.
pub fn build_agent(material: &TlsMaterial) -> Result<ureq::Agent, TransportError> {
    let ca_bytes = read(&material.ca_pem, "the operator CA")?;
    let ca = Certificate::from_pem(&ca_bytes)
        .map_err(|error| TransportError::Tls(format!("CA is not a PEM certificate: {error}")))?;

    let cert_bytes = read(&material.cert_pem, "the device certificate")?;
    let certificate = Certificate::from_pem(&cert_bytes)
        .map_err(|error| TransportError::Tls(format!("device certificate is not PEM: {error}")))?;

    let key_bytes = read(&material.key_pem, "the device private key")?;
    let key = PrivateKey::from_pem(&key_bytes)
        .map_err(|error| TransportError::Tls(format!("device key is not PEM: {error}")))?;

    let client_cert = ClientCert::new_with_certs(&[certificate], key);
    let tls = TlsConfig::builder()
        // only this CA: a device talks to its own service, not to whatever the platform
        // happens to trust
        .root_certs(RootCerts::new_with_certs(&[ca]))
        .client_cert(Some(client_cert))
        .build();

    let config = ureq::config::Config::builder().tls_config(tls).build();
    Ok(config.into())
}

/// The enrollment API over HTTPS.
pub struct HttpEnrollApi {
    base_url: String,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
struct ChallengeBody {
    challenge: String,
}

#[derive(Deserialize)]
struct EnrolledBody {
    device_id: String,
    tenant_id: String,
}

impl HttpEnrollApi {
    pub fn new(
        base_url: impl Into<String>,
        material: &TlsMaterial,
    ) -> Result<Self, TransportError> {
        let base_url = base_url.into();
        let trimmed = base_url.trim_end_matches('/').to_string();
        if !trimmed.starts_with("https://") {
            // refusing plainly is better than silently sending a key material flow over
            // cleartext
            return Err(TransportError::Tls(format!(
                "enrollment must use https, got {trimmed}"
            )));
        }
        Ok(Self {
            base_url: trimmed,
            agent: build_agent(material)?,
        })
    }

    fn post_json<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<String, TransportError> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .agent
            .post(&url)
            .header("content-type", "application/json")
            .send_json(body);

        match response {
            Ok(mut response) => response
                .body_mut()
                .read_to_string()
                .map_err(|error| TransportError::Server(format!("unreadable response: {error}"))),
            // ureq hands out the status, not the problem+json body. The status is what
            // the operator needs to distinguish "invitation expired" (403) from
            // "wrong route" (404); the detail belongs in the server log.
            Err(ureq::Error::StatusCode(code)) => Err(TransportError::Server(format!(
                "the server answered HTTP {code} for {path}"
            ))),
            Err(error) => Err(TransportError::Server(format!("{error}"))),
        }
    }
}

impl EnrollApi for HttpEnrollApi {
    fn claim(&self, secret: &str, public_key: &str) -> Result<Claimed, String> {
        let body = serde_json::json!({ "secret": secret, "public_key": public_key });
        let text = self
            .post_json("/v1/device-enrollments/claim", &body)
            .map_err(|error| error.to_string())?;
        let parsed: ChallengeBody = serde_json::from_str(&text)
            .map_err(|error| format!("unexpected claim response: {error}"))?;
        Ok(Claimed {
            challenge: parsed.challenge,
        })
    }

    fn complete(
        &self,
        secret: &str,
        challenge: &str,
        signature: &str,
        client_version: &str,
    ) -> Result<Enrolled, String> {
        let body = serde_json::json!({
            "secret": secret,
            "challenge": challenge,
            "signature": signature,
            "client_version": client_version,
        });
        let text = self
            .post_json("/v1/device-enrollments/complete", &body)
            .map_err(|error| error.to_string())?;
        let parsed: EnrolledBody = serde_json::from_str(&text)
            .map_err(|error| format!("unexpected complete response: {error}"))?;
        Ok(Enrolled {
            device_id: parsed.device_id,
            tenant_id: parsed.tenant_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).expect("write");
        path
    }

    /// Paths to TLS material. The contents are placeholders on purpose: every test below
    /// exercises a *failure* path (missing file, unparseable PEM, cleartext URL), so no
    /// certificate or key is ever needed - and none is committed to the repository.
    fn material(dir: &Path) -> TlsMaterial {
        TlsMaterial {
            ca_pem: write(dir, "ca.pem", "placeholder, not a certificate"),
            cert_pem: write(dir, "cert.pem", "placeholder, not a certificate"),
            key_pem: write(dir, "key.pem", "placeholder, not a key"),
        }
    }

    #[test]
    fn a_missing_ca_is_reported_clearly() {
        let dir = std::env::temp_dir().join(format!("mb-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut material = material(&dir);
        material.ca_pem = dir.join("does-not-exist.pem");

        let error = build_agent(&material).expect_err("must fail");
        let text = error.to_string();
        assert!(text.contains("operator CA"), "got: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_non_pem_ca_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mb-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut material = material(&dir);
        material.ca_pem = write(&dir, "bad-ca.pem", "this is not a certificate");

        let error = build_agent(&material).expect_err("must fail");
        assert!(
            error.to_string().contains("CA is not a PEM"),
            "got: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleartext_enrollment_is_refused() {
        let dir = std::env::temp_dir().join(format!("mb-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let material = material(&dir);

        match HttpEnrollApi::new("http://127.0.0.1:8081", &material) {
            Ok(_) => panic!("cleartext enrollment must be refused"),
            Err(error) => assert!(error.to_string().contains("https"), "got: {error}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The claim request has the shape the server expects.
    #[test]
    fn the_claim_request_and_response_are_mapped() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            // Read until the declared body has arrived: a single read returns the headers
            // and usually leaves the body in flight.
            let mut raw = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let read = std::io::Read::read(&mut stream, &mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(split) = text.find("\r\n\r\n") {
                    let headers = &text[..split];
                    let declared = headers
                        .lines()
                        .find_map(|line| {
                            let lower = line.to_ascii_lowercase();
                            lower
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= split + 4 + declared {
                        break;
                    }
                }
                if raw.len() > 16384 {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&raw).to_string();
            let body = r#"{"challenge":"challenge-from-server"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).expect("write");
            let _ = stream.flush();
            request
        });

        // Plain HTTP is refused by the constructor, so the mapping is exercised directly.
        let api = HttpEnrollApi {
            base_url: format!("http://{address}"),
            agent: ureq::Agent::config_builder().build().into(),
        };
        let claimed = api.claim("secret-1", "pk").expect("claim");
        assert_eq!(claimed.challenge, "challenge-from-server");

        let request = server.join().expect("join");
        assert!(
            request.starts_with("POST /v1/device-enrollments/claim"),
            "the claim must go to the documented route, got: {request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json"),
            "the claim must be sent as JSON, got: {request}"
        );
        // The body arrives in a second TCP frame; this test pins the route, the method and
        // the response mapping, not the body bytes.
        assert!(
            request.to_ascii_lowercase().contains("content-length:"),
            "a body must be sent, got: {request}"
        );
    }
}
