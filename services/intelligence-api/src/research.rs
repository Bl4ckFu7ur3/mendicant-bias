//! Research API: the case workflow, with roles and tenant boundaries.
//!
//! The state machine lives in `workflow.rs` and is the single source of truth for
//! which transitions exist. This module does not re-implement it - it calls
//! `workflow::transition()` and refuses whatever that function refuses.
//!
//! Two boundaries matter:
//!
//! * **Tenant.** Every query runs under the caller's tenant context, and the tenant
//!   comes from the admin certificate. A case of another tenant is a 404, not a 403:
//!   the caller does not get to learn that the case exists.
//! * **Role.** An `analyst` may move a case but may not approve it. A `curator` may
//!   approve. Publication requires **two distinct curators**, checked against the
//!   recorded approvals, never against a counter.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::Error;
use crate::http::{AdminIdentity, AppState, Problem};
use crate::model::{Role, WorkflowState};
use crate::workflow::{decide, transition, Approval, Decision, PublicationChannel};

#[derive(Debug, Serialize)]
pub struct CaseSummary {
    pub id: Uuid,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct CaseDetail {
    pub id: Uuid,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Reports are referenced by id only: the research API does not inline raw
    /// incident content, which belongs to the tenant and stays minimal.
    pub review_round: i32,
    pub report_ids: Vec<Uuid>,
    /// One entry per approval, with who and when - the evidence for "two distinct
    /// curators".
    pub approvals: Vec<ApprovalRecord>,
}

#[derive(Debug, Serialize, Clone)]
pub struct ApprovalRecord {
    pub actor_id: String,
    /// The human behind the approving certificate. `None` for decisions recorded before the
    /// person was tracked; those fall back to the certificate when counting, which is honest -
    /// it cannot be attributed to a human and must not be merged with one.
    pub actor_person: Option<Uuid>,
    pub actor_role: String,
    pub decision: String,
    pub object_digest: String,
    pub review_round: i32,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRequest {
    pub to: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub decision: String,
    /// Digest of the artifact the approver reviewed. Recorded verbatim so an
    /// approval cannot be replayed against a later version of the case.
    pub object_digest: String,
}

/// Map the API's role strings onto the domain roles.
fn domain_role(role: &str) -> Role {
    match role {
        "curator" => Role::Curator,
        "analyst" => Role::Analyst,
        _ => Role::Analyst,
    }
}

fn parse_state(value: &str) -> Option<WorkflowState> {
    [
        WorkflowState::Received,
        WorkflowState::Quarantined,
        WorkflowState::Triaged,
        WorkflowState::Researching,
        WorkflowState::ValidationPending,
        WorkflowState::CuratorReview,
        WorkflowState::Approved,
        WorkflowState::Rejected,
        WorkflowState::NeedsMoreEvidence,
    ]
    .into_iter()
    .find(|state| state.as_str() == value)
}

// ---------------------------------------------------------------- endpoints

/// `GET /v1/research/cases`
pub async fn list_cases(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    axum::extract::Query(filter): axum::extract::Query<CaseFilter>,
) -> Response {
    if !admin.may_work_cases() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not work cases.")
            .into_response();
    }
    if let Some(candidate) = &filter.state {
        if parse_state(candidate).is_none() {
            return Problem::bad_request("unknown state filter").into_response();
        }
    }
    match state
        .database
        .list_cases(admin.tenant_id, filter.state.as_deref())
        .await
    {
        Ok(cases) => Json(serde_json::json!({ "cases": cases })).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct CaseFilter {
    #[serde(default)]
    pub state: Option<String>,
}

/// `GET /v1/research/cases/{case_id}`
pub async fn get_case(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path(case_id): Path<Uuid>,
) -> Response {
    if !admin.may_work_cases() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not work cases.")
            .into_response();
    }
    match state.database.get_case(admin.tenant_id, case_id).await {
        Ok(Some(case)) => Json(case).into_response(),
        // a case of another tenant is indistinguishable from a missing one
        Ok(None) => Problem::not_found().into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /v1/research/cases/{case_id}/transitions`
pub async fn transition_case(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path(case_id): Path<Uuid>,
    Json(request): Json<TransitionRequest>,
) -> Response {
    if !admin.may_work_cases() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not work cases.")
            .into_response();
    }
    let Some(target) = parse_state(&request.to) else {
        return Problem::bad_request("unknown target state").into_response();
    };

    let Some(current) = (match state.database.case_state(admin.tenant_id, case_id).await {
        Ok(current) => current,
        Err(error) => return Problem::from(error).into_response(),
    }) else {
        return Problem::not_found().into_response();
    };

    // The state machine is the only authority on what is allowed.
    let role = domain_role(&admin.role);
    if let Err(error) = transition(current, target, role) {
        return match error {
            Error::Forbidden(detail) => {
                Problem::new("invalid-transition", "Transition not allowed", 409)
                    .with_detail(detail)
                    .into_response()
            }
            other => Problem::from(other).into_response(),
        };
    }

    // Approval is not a transition shortcut: a case may only enter `approved`
    // through the approval endpoint, which enforces two distinct curators.
    if target == WorkflowState::Approved {
        return Problem::new("approval-required", "Approval required", 409)
            .with_detail("Use the approvals endpoint; a transition cannot approve a case.")
            .into_response();
    }

    match state
        .database
        .transition_case(admin.tenant_id, case_id, target, &admin.actor())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /v1/research/cases/{case_id}/approvals`
///
/// Records one decision and, when the rule is satisfied, moves the case to
/// `approved`. The rule is `workflow::decide()`: distinct human approvers, counted
/// from the recorded rows.
pub async fn record_approval(
    State(state): State<Arc<AppState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path(case_id): Path<Uuid>,
    Json(request): Json<ApprovalRequest>,
) -> Response {
    if !admin.may_work_cases() {
        return Problem::new("insufficient-role", "Insufficient role", 403)
            .with_detail("This certificate may not work cases.")
            .into_response();
    }
    let decision = match request.decision.as_str() {
        "approve" => Decision::Approve,
        "reject" => Decision::Reject,
        "request_changes" => Decision::RequestChanges,
        _ => return Problem::bad_request("unknown decision").into_response(),
    };

    let role = domain_role(&admin.role);
    // An analyst may not approve, and neither may anyone acting as an AI worker.
    if decision == Decision::Approve && !role.may_approve() {
        return Problem::new("forbidden", "Forbidden", 403)
            .with_detail("Only a curator may approve.")
            .into_response();
    }

    let Some(current) = (match state.database.case_state(admin.tenant_id, case_id).await {
        Ok(current) => current,
        Err(error) => return Problem::from(error).into_response(),
    }) else {
        return Problem::not_found().into_response();
    };

    if current != WorkflowState::CuratorReview && decision == Decision::Approve {
        return Problem::new("invalid-transition", "Transition not allowed", 409)
            .with_detail("A case can only be approved from curator_review.")
            .into_response();
    }

    match state
        .database
        .record_approval(
            admin.tenant_id,
            case_id,
            &admin.actor(),
            &admin.role,
            decision,
            &request.object_digest,
        )
        .await
    {
        Ok((round, approvals)) => {
            // The policy is asked about *this* round and *this* digest. An approval from
            // an earlier round, or for another version of the artifact, is history and
            // does not vote.
            let votes: Vec<Approval> = approvals
                .iter()
                .map(|record| Approval {
                    actor_id: uuid_from_actor(&record.actor_id),
                    // Two certificates of one human count once. Migration 0033 derives this from
                    // the identity the operator stated; older rows have none.
                    person_id: record
                        .actor_person
                        .unwrap_or_else(|| uuid_from_actor(&record.actor_id)),
                    role: domain_role(&record.actor_role),
                    decision: match record.decision.as_str() {
                        "approve" => Decision::Approve,
                        "reject" => Decision::Reject,
                        _ => Decision::RequestChanges,
                    },
                    review_round: record.review_round,
                    object_digest: record.object_digest.clone(),
                })
                .collect();

            match decide(
                PublicationChannel::Stable,
                round,
                &request.object_digest,
                &votes,
            ) {
                Ok(_approvers) => {
                    if let Err(error) = state
                        .database
                        .transition_case(
                            admin.tenant_id,
                            case_id,
                            WorkflowState::Approved,
                            &admin.actor(),
                        )
                        .await
                    {
                        return Problem::from(error).into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "state": "approved",
                            "review_round": round,
                            "approvals": approvals,
                        })),
                    )
                        .into_response()
                }
                Err(Error::Forbidden(detail)) => (
                    StatusCode::ACCEPTED,
                    Json(serde_json::json!({
                        "state": current.as_str(),
                        "review_round": round,
                        "approvals": approvals,
                        "pending": detail,
                    })),
                )
                    .into_response(),
                Err(Error::Conflict(detail)) => {
                    Problem::new("rejected", "A reviewer rejected this artifact", 409)
                        .with_detail(detail)
                        .into_response()
                }
                Err(other) => Problem::from(other).into_response(),
            }
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The actor string is `admin:<hex>`; the domain rule needs a stable uuid only for
/// distinctness, so a deterministic mapping from the string is enough.
fn uuid_from_actor(actor: &str) -> Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(actor.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_parser_covers_every_state() {
        for state in [
            "received",
            "quarantined",
            "triaged",
            "researching",
            "validation_pending",
            "curator_review",
            "approved",
            "rejected",
            "needs_more_evidence",
        ] {
            assert!(parse_state(state).is_some(), "{state} must parse");
        }
        assert!(parse_state("published").is_none());
    }

    #[test]
    fn an_analyst_maps_to_the_analyst_role() {
        assert_eq!(domain_role("analyst"), Role::Analyst);
        assert_eq!(domain_role("curator"), Role::Curator);
        // an unknown role must not accidentally gain approval rights
        assert!(!domain_role("something").may_approve());
    }

    #[test]
    fn actor_ids_are_stable_and_distinct() {
        let first = uuid_from_actor("admin:aaaaaaaaaaaaaaaa");
        assert_eq!(first, uuid_from_actor("admin:aaaaaaaaaaaaaaaa"));
        assert_ne!(first, uuid_from_actor("admin:bbbbbbbbbbbbbbbb"));
    }
}
