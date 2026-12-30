//! HTTPS transport for the OSV and KEV endpoints.
//!
//! The only place in the agent that opens a network connection, and it is only
//! constructed when online mode was explicitly requested.

use crate::osv::{HttpTransport, TransportError};

/// Hard limits: a stalled endpoint must not hang the agent.
const CONNECT_TIMEOUT_SECONDS: u64 = 10;
const TOTAL_TIMEOUT_SECONDS: u64 = 30;
/// A feed document larger than this is refused before it is parsed.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

pub struct HttpsTransport {
    user_agent: String,
}

impl HttpsTransport {
    pub fn new() -> Self {
        Self {
            user_agent: format!("mendicant-bias-agent/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

impl Default for HttpsTransport {
    fn default() -> Self {
        Self::new()
    }
}

fn map_error(error: ureq::Error) -> TransportError {
    match error {
        ureq::Error::StatusCode(status) => TransportError {
            status: Some(status),
            message: format!("HTTP {status}"),
        },
        other => TransportError {
            status: None,
            message: other.to_string(),
        },
    }
}

fn read_body(mut response: ureq::Body) -> Result<String, TransportError> {
    response
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(|error| TransportError {
            status: None,
            message: format!("could not read response body: {error}"),
        })
}

impl HttpTransport for HttpsTransport {
    fn post_json(&self, url: &str, body: &str) -> Result<String, TransportError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            // Do not follow redirects: a compromised endpoint could redirect the
            // batch POST (307/308 keeps the body) to another host.
            .max_redirects(0)
            .timeout_connect(Some(std::time::Duration::from_secs(
                CONNECT_TIMEOUT_SECONDS,
            )))
            .timeout_global(Some(std::time::Duration::from_secs(TOTAL_TIMEOUT_SECONDS)))
            .user_agent(&self.user_agent)
            .build()
            .into();
        let response = agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(map_error)?;
        read_body(response.into_body())
    }

    fn get(&self, url: &str) -> Result<String, TransportError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            // Do not follow redirects: a compromised endpoint could redirect the
            // batch POST (307/308 keeps the body) to another host.
            .max_redirects(0)
            .timeout_connect(Some(std::time::Duration::from_secs(
                CONNECT_TIMEOUT_SECONDS,
            )))
            .timeout_global(Some(std::time::Duration::from_secs(TOTAL_TIMEOUT_SECONDS)))
            .user_agent(&self.user_agent)
            .build()
            .into();
        let response = agent.get(url).call().map_err(map_error)?;
        read_body(response.into_body())
    }
}
