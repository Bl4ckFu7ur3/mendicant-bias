//! OSV query batch adapter.
//!
//! Contract notes that shape this code (see docs/PHASE_2_SPEC.md, section 12):
//!
//! * `POST /v1/querybatch` answers in request order, but an entry may be empty.
//!   An empty entry means "no match", never "not affected by anything".
//! * an entry carries only `id` and `modified`; full records need
//!   `GET /v1/vulns/{id}`.
//! * a batch is limited to 1000 queries, so larger inventories are chunked and
//!   the answers are mapped back to the original index.
//! * `next_page_token` must be followed per query.
//! * 400 is fatal, 429 and 5xx are retried with backoff, and every failure is
//!   surfaced — never converted into an empty result.
//!
//! The transport is a trait so tests can exercise all of this without network.

use serde::{Deserialize, Serialize};
use std::thread;
use std::time::Duration;

/// Maximum number of queries OSV accepts in one batch request.
pub const MAX_BATCH_QUERIES: usize = 1000;

/// Upper bound for a single page walk, so a broken token cannot loop forever.
pub const MAX_PAGES_PER_QUERY: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageKey {
    pub name: String,
    pub ecosystem: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Query {
    pub package: PackageKey,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchEntry>,
}

#[derive(Debug, Deserialize, Default)]
struct BatchEntry {
    #[serde(default)]
    vulns: Vec<VulnerabilityRef>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct VulnerabilityRef {
    pub id: String,
    #[serde(default)]
    pub modified: Option<String>,
}

/// Full OSV record, reduced to the fields Phase 2 uses.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Vulnerability {
    pub id: String,
    #[serde(default)]
    pub modified: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub severity: Vec<Severity>,
    #[serde(default)]
    pub affected: Vec<Affected>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Severity {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub score: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Affected {
    #[serde(default)]
    pub package: Option<AffectedPackage>,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default)]
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AffectedPackage {
    #[serde(default)]
    pub ecosystem: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Range {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub events: Vec<RangeEvent>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RangeEvent {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// Transport abstraction: production uses ureq, tests use a scripted double.
pub trait HttpTransport {
    fn post_json(&self, url: &str, body: &str) -> Result<String, TransportError>;
    fn get(&self, url: &str) -> Result<String, TransportError>;
}

/// Borrowed transports are transports too, so a test can keep a handle on its
/// scripted double and inspect the calls after the client consumed it.
impl<T: HttpTransport> HttpTransport for &T {
    fn post_json(&self, url: &str, body: &str) -> Result<String, TransportError> {
        (*self).post_json(url, body)
    }

    fn get(&self, url: &str) -> Result<String, TransportError> {
        (*self).get(url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub status: Option<u16>,
    pub message: String,
}

impl TransportError {
    pub fn retryable(&self) -> bool {
        match self.status {
            // 400 is our fault, 404 is a missing record: retrying cannot help.
            Some(400) | Some(404) => false,
            // rate limit and server-side problems are worth another attempt
            Some(429) => true,
            Some(status) if (500..=599).contains(&status) => true,
            Some(_) => false,
            // network level failure
            None => true,
        }
    }
}

#[derive(Debug)]
pub enum OsvError {
    Transport(TransportError),
    InvalidResponse(String),
    TooManyPages { query: String },
}

impl std::fmt::Display for OsvError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => write!(
                formatter,
                "OSV transport error ({}): {}",
                error
                    .status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "network".to_string()),
                error.message
            ),
            Self::InvalidResponse(message) => write!(formatter, "OSV response invalid: {message}"),
            Self::TooManyPages { query } => {
                write!(
                    formatter,
                    "OSV pagination for '{query}' exceeded {MAX_PAGES_PER_QUERY} pages"
                )
            }
        }
    }
}

impl std::error::Error for OsvError {}

pub struct OsvClient<T: HttpTransport> {
    transport: T,
    base_url: String,
    pub retries: u32,
    pub retry_delay: Duration,
}

impl<T: HttpTransport> OsvClient<T> {
    pub fn new(transport: T, base_url: impl Into<String>) -> Self {
        Self {
            transport,
            base_url: base_url.into(),
            retries: 3,
            retry_delay: Duration::from_millis(500),
        }
    }

    /// Run a batch query for many packages, chunked to the documented limit.
    ///
    /// Returns one vector per input query, in input order. An empty vector
    /// means the API had no entry for that package.
    pub fn query_batch(&self, queries: &[Query]) -> Result<Vec<Vec<VulnerabilityRef>>, OsvError> {
        let mut results: Vec<Vec<VulnerabilityRef>> = Vec::with_capacity(queries.len());
        for chunk in queries.chunks(MAX_BATCH_QUERIES) {
            let mut chunk_results = self.query_batch_chunk(chunk)?;
            results.append(&mut chunk_results);
        }
        Ok(results)
    }

    fn query_batch_chunk(&self, queries: &[Query]) -> Result<Vec<Vec<VulnerabilityRef>>, OsvError> {
        let mut collected: Vec<Vec<VulnerabilityRef>> = vec![Vec::new(); queries.len()];
        let mut pending: Vec<(usize, String)> = Vec::new();

        let first = self.post_batch(queries)?;
        if first.results.len() != queries.len() {
            return Err(OsvError::InvalidResponse(format!(
                "{} results for {} queries",
                first.results.len(),
                queries.len()
            )));
        }
        for (index, entry) in first.results.into_iter().enumerate() {
            collected[index].extend(entry.vulns);
            if let Some(token) = entry.next_page_token {
                if !token.is_empty() {
                    pending.push((index, token));
                }
            }
        }

        let mut pages = 0usize;
        while !pending.is_empty() {
            pages += 1;
            if pages > MAX_PAGES_PER_QUERY * queries.len().max(1) {
                return Err(OsvError::TooManyPages {
                    query: queries
                        .first()
                        .map(|query| query.package.name.clone())
                        .unwrap_or_default(),
                });
            }
            let (indices, page_queries): (Vec<usize>, Vec<Query>) = pending
                .iter()
                .map(|(index, token)| {
                    let mut query = queries[*index].clone();
                    query.page_token = Some(token.clone());
                    (*index, query)
                })
                .unzip();

            let response = self.post_batch(&page_queries)?;
            if response.results.len() != page_queries.len() {
                return Err(OsvError::InvalidResponse(format!(
                    "{} results for {} paginated queries",
                    response.results.len(),
                    page_queries.len()
                )));
            }
            let mut next_pending = Vec::new();
            for (position, entry) in response.results.into_iter().enumerate() {
                let index = indices[position];
                collected[index].extend(entry.vulns);
                if let Some(token) = entry.next_page_token {
                    if !token.is_empty() {
                        next_pending.push((index, token));
                    }
                }
            }
            pending = next_pending;
        }

        Ok(collected)
    }

    fn post_batch(&self, queries: &[Query]) -> Result<BatchResponse, OsvError> {
        let body = serde_json::json!({ "queries": queries }).to_string();
        let url = format!("{}/v1/querybatch", self.base_url.trim_end_matches('/'));
        let response = self.with_retries(|| self.transport.post_json(&url, &body))?;
        serde_json::from_str(&response)
            .map_err(|error| OsvError::InvalidResponse(format!("batch JSON: {error}")))
    }

    /// GET an arbitrary document with the same retry policy (used for the KEV feed).
    pub fn transport_get(&self, url: &str) -> Result<String, OsvError> {
        self.with_retries(|| self.transport.get(url))
    }

    /// Fetch a full vulnerability record.
    pub fn fetch_vulnerability(&self, id: &str) -> Result<Vulnerability, OsvError> {
        let url = format!("{}/v1/vulns/{}", self.base_url.trim_end_matches('/'), id);
        let response = self.with_retries(|| self.transport.get(&url))?;
        let vulnerability: Vulnerability = serde_json::from_str(&response)
            .map_err(|error| OsvError::InvalidResponse(format!("vulnerability JSON: {error}")))?;
        // The id comes from a previous response; a record that claims a
        // different id must not be cached or evaluated under this one.
        if vulnerability.id != id {
            return Err(OsvError::InvalidResponse(format!(
                "requested {id}, received {}",
                vulnerability.id
            )));
        }
        Ok(vulnerability)
    }

    fn with_retries<F>(&self, mut operation: F) -> Result<String, OsvError>
    where
        F: FnMut() -> Result<String, TransportError>,
    {
        let mut attempt = 0u32;
        loop {
            match operation() {
                Ok(body) => return Ok(body),
                Err(error) => {
                    if attempt >= self.retries || !error.retryable() {
                        return Err(OsvError::Transport(error));
                    }
                    // linear backoff, bounded so a test cannot hang
                    let delay = self.retry_delay * (attempt + 1);
                    thread::sleep(delay.min(Duration::from_secs(2)));
                    attempt += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Scripted transport: hands out queued responses and records requests.
    struct MockTransport {
        responses: RefCell<Vec<Result<String, TransportError>>>,
        requests: RefCell<Vec<(String, String)>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Result<String, TransportError>>) -> Self {
            Self {
                responses: RefCell::new(responses),
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn post_json(&self, url: &str, body: &str) -> Result<String, TransportError> {
            self.requests
                .borrow_mut()
                .push((url.to_string(), body.to_string()));
            self.responses.borrow_mut().remove(0)
        }

        fn get(&self, url: &str) -> Result<String, TransportError> {
            self.requests
                .borrow_mut()
                .push((url.to_string(), String::new()));
            self.responses.borrow_mut().remove(0)
        }
    }

    fn query(name: &str, version: &str) -> Query {
        Query {
            package: PackageKey {
                name: name.to_string(),
                ecosystem: "Debian".to_string(),
            },
            version: version.to_string(),
            page_token: None,
        }
    }

    fn client(responses: Vec<Result<String, TransportError>>) -> OsvClient<MockTransport> {
        let mut client = OsvClient::new(MockTransport::new(responses), "https://api.osv.dev");
        client.retry_delay = Duration::from_millis(1);
        client
    }

    #[test]
    fn maps_results_back_to_input_order() {
        let transport = MockTransport::new(vec![Ok(r#"{"results":[
            {"vulns":[{"id":"OSV-2"}]},
            {},
            {"vulns":[{"id":"OSV-3"},{"id":"OSV-4"}]}
        ]}"#
        .to_string())]);
        let client = OsvClient::new(transport, "https://api.osv.dev");
        let results = client
            .query_batch(&[query("a", "1"), query("b", "1"), query("c", "1")])
            .unwrap();
        assert_eq!(results[0][0].id, "OSV-2");
        assert!(
            results[1].is_empty(),
            "empty entry stays empty, never 'safe'"
        );
        assert_eq!(results[2].len(), 2);
    }

    #[test]
    fn splits_batches_at_the_documented_limit() {
        let empty = r#"{"results":[]}"#;
        // two chunks of at most 1000 -> two responses with matching lengths
        let first: String = format!("{{\"results\":[{}]}}", ["{}"; MAX_BATCH_QUERIES].join(","));
        let second: String = format!("{{\"results\":[{}]}}", ["{}"; 5].join(","));
        let _ = empty;
        let transport = MockTransport::new(vec![Ok(first), Ok(second)]);
        let client = OsvClient::new(transport, "https://api.osv.dev");
        let queries: Vec<Query> = (0..MAX_BATCH_QUERIES + 5)
            .map(|index| query(&format!("pkg{index}"), "1"))
            .collect();
        let results = client.query_batch(&queries).unwrap();
        assert_eq!(results.len(), queries.len());
        let requests = client.transport.requests.borrow();
        assert_eq!(requests.len(), 2, "expected exactly two batch requests");
    }

    #[test]
    fn follows_next_page_token_per_query() {
        let page_one = r#"{"results":[{"vulns":[{"id":"OSV-1"}],"next_page_token":"tok"}]}"#;
        let page_two = r#"{"results":[{"vulns":[{"id":"OSV-9"}]}]}"#;
        let transport =
            MockTransport::new(vec![Ok(page_one.to_string()), Ok(page_two.to_string())]);
        let client = OsvClient::new(transport, "https://api.osv.dev");
        let results = client.query_batch(&[query("a", "1")]).unwrap();
        assert_eq!(results[0].len(), 2);
        let requests = client.transport.requests.borrow();
        assert!(
            requests[1].1.contains("tok"),
            "second request must carry the page token"
        );
    }

    #[test]
    fn retries_rate_limits_and_server_errors() {
        let retryable = || TransportError {
            status: Some(429),
            message: "slow down".to_string(),
        };
        let transport = MockTransport::new(vec![
            Err(retryable()),
            Err(TransportError {
                status: Some(503),
                message: "unavailable".to_string(),
            }),
            Ok(r#"{"results":[{}]}"#.to_string()),
        ]);
        let mut client = OsvClient::new(transport, "https://api.osv.dev");
        client.retry_delay = Duration::from_millis(1);
        let results = client.query_batch(&[query("a", "1")]).unwrap();
        assert_eq!(results[0].len(), 0);
        assert_eq!(client.transport.requests.borrow().len(), 3);
    }

    #[test]
    fn surfaces_bad_request_without_retrying() {
        let transport = MockTransport::new(vec![Err(TransportError {
            status: Some(400),
            message: "invalid query".to_string(),
        })]);
        let client = OsvClient::new(transport, "https://api.osv.dev");
        let error = client.query_batch(&[query("a", "1")]).unwrap_err();
        assert!(matches!(error, OsvError::Transport(_)));
        assert_eq!(client.transport.requests.borrow().len(), 1);
    }

    #[test]
    fn gives_up_after_the_retry_budget() {
        let errors: Vec<Result<String, TransportError>> = (0..6)
            .map(|_| {
                Err(TransportError {
                    status: Some(500),
                    message: "boom".to_string(),
                })
            })
            .collect();
        let mut client = OsvClient::new(MockTransport::new(errors), "https://api.osv.dev");
        client.retry_delay = Duration::from_millis(1);
        client.retries = 2;
        assert!(client.query_batch(&[query("a", "1")]).is_err());
        assert_eq!(client.transport.requests.borrow().len(), 3);
    }

    #[test]
    fn rejects_mismatched_result_counts() {
        let transport = MockTransport::new(vec![Ok(r#"{"results":[{}]}"#.to_string())]);
        let client = OsvClient::new(transport, "https://api.osv.dev");
        let error = client
            .query_batch(&[query("a", "1"), query("b", "1")])
            .unwrap_err();
        assert!(matches!(error, OsvError::InvalidResponse(_)));
    }

    #[test]
    fn parses_a_full_vulnerability_record() {
        let record = r#"{
            "id":"OSV-2026-1","modified":"2026-01-02T03:04:05Z",
            "aliases":["CVE-2026-0001"],"withdrawn":null,
            "severity":[{"type":"CVSS_V3","score":"7.5"}],
            "affected":[{"package":{"ecosystem":"Debian","name":"bash"},
                         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.2.15-3"}]}]}]
        }"#;
        let client = client(vec![Ok(record.to_string())]);
        let vulnerability = client.fetch_vulnerability("OSV-2026-1").unwrap();
        assert_eq!(vulnerability.id, "OSV-2026-1");
        assert_eq!(vulnerability.aliases, vec!["CVE-2026-0001"]);
        let affected = &vulnerability.affected[0];
        assert_eq!(
            affected.package.as_ref().unwrap().name.as_deref(),
            Some("bash")
        );
        assert_eq!(
            affected.ranges[0].events[1].fixed.as_deref(),
            Some("5.2.15-3")
        );
    }
}
