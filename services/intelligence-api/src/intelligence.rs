//! Slice D: the read-only public intelligence feed.
//!
//! Two endpoints, both read-only:
//!
//! * `GET /v1/intelligence/records` - page through published records by cursor
//! * `GET /v1/intelligence/records/{id}` — one record
//!
//! What reaches this feed is decided elsewhere and cannot be influenced here: a record only
//! exists if a research case was approved by two distinct curators for the digest it
//! published, and the database function that creates it re-checks that. This module never
//! writes, never derives a record from a submission, and never returns anything that is not
//! `approved`.
//!
//! **Cursor, not offset.** `seq` is a monotonic identity column in `public_intel`. An
//! offset-based page skips or repeats records when new rows are published between two
//! requests; a cursor cannot. The cursor is the last `seq` the client saw, encoded as a
//! bare integer - there is nothing to sign, because the value only decides where to
//! continue, not what is visible.
//!
//! The route sits behind the same mutual TLS as the rest of the service. Opening it to
//! anonymous readers is a deployment decision (a separate listener or a proxy), not
//! something this endpoint does by itself.

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::http::{AppState, Problem};

/// Default page size and the ceiling the database enforces anyway.
const DEFAULT_LIMIT: i32 = 25;
const MAX_LIMIT: i32 = 100;

#[derive(Debug, Serialize)]
pub struct PublicRecord {
    pub id: Uuid,
    pub kind: String,
    pub product: String,
    pub version_scope: String,
    pub confidence: f32,
    pub valid_from: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<DateTime<Utc>>,
    pub published_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub records: Vec<PublicRecord>,
    /// Opaque to the client: pass it back as `cursor`. Absent when the page is the last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Cursor from a previous response. A non-numeric cursor is a client error, not a
    /// silent restart from the beginning - that would hide records without saying so.
    pub cursor: Option<String>,
    /// Parsed by hand: axum's own rejection would answer with plain text instead of
    /// problem+json, and the contract says every error is a problem document.
    pub limit: Option<String>,
}

fn parse_cursor(raw: Option<&str>) -> Result<i64, Problem> {
    match raw {
        None => Ok(0),
        Some(value) => value
            .trim()
            .parse::<i64>()
            .map_err(|_| Problem::bad_request("cursor must be the value from a previous response")),
    }
}

/// `GET /v1/intelligence/records`
pub async fn list(State(state): State<Arc<AppState>>, Query(query): Query<ListQuery>) -> Response {
    let after = match parse_cursor(query.cursor.as_deref()) {
        Ok(value) => value,
        Err(problem) => return problem.into_response(),
    };

    let limit = match query.limit.as_deref() {
        None => DEFAULT_LIMIT,
        Some(raw) => match raw.trim().parse::<i32>() {
            Ok(value) => value.clamp(1, MAX_LIMIT),
            Err(_) => {
                return Problem::bad_request(format!(
                    "limit must be a number between 1 and {MAX_LIMIT}"
                ))
                .into_response()
            }
        },
    };

    // One extra row tells us whether there is a next page without a second query and
    // without a count over a public table.
    match state.database.public_records(after, limit + 1).await {
        Ok(mut rows) => {
            let has_more = rows.len() as i32 > limit;
            if has_more {
                rows.truncate(limit as usize);
            }
            let next_cursor = if has_more {
                rows.last().map(|record| record.1.to_string())
            } else {
                None
            };
            let records: Vec<PublicRecord> = rows.into_iter().map(|(record, _)| record).collect();
            Json(Page {
                records,
                next_cursor,
            })
            .into_response()
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `GET /v1/intelligence/records/{record_id}`
pub async fn get(State(state): State<Arc<AppState>>, Path(record_id): Path<Uuid>) -> Response {
    match state.database.public_record(record_id).await {
        // A record that is not approved is indistinguishable from one that does not exist:
        // the feed does not confirm the existence of drafts to anonymous callers.
        Ok(None) => Problem::not_found().into_response(),
        Ok(Some(record)) => Json(record).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_cursor_starts_at_the_beginning() {
        assert_eq!(parse_cursor(None).expect("ok"), 0);
    }

    #[test]
    fn a_valid_cursor_is_accepted() {
        assert_eq!(parse_cursor(Some("42")).expect("ok"), 42);
        assert_eq!(parse_cursor(Some(" 7 ")).expect("ok"), 7);
    }

    #[test]
    fn a_garbage_cursor_is_a_client_error() {
        // Silently restarting from zero would hide the records the client has not seen.
        assert!(parse_cursor(Some("abc")).is_err());
        assert!(parse_cursor(Some("")).is_err());
        assert!(
            parse_cursor(Some("-1")).is_ok(),
            "negative is parsed, the query ignores it"
        );
    }
}
