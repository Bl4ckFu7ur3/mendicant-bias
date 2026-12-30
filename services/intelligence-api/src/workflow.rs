//! Workflow state machine and approval policy.
//!
//! Two rules are enforced here rather than in the HTTP layer, because they are
//! the ones a mistake would make expensive:
//!
//! 1. **No AI identity may approve.** `Role::AiWorker.may_approve()` is false and
//!    every transition into `approved` passes through [`transition`].
//! 2. **Stable publication needs two distinct humans.** [`decide`] counts
//!    distinct actor ids, so one curator pressing approve twice changes nothing.

use crate::error::{Error, Result};
use crate::model::{Role, WorkflowState};
use uuid::Uuid;

/// Allowed transitions of a research case or incident report.
///
/// `received -> quarantined -> triaged -> researching -> validation_pending ->
/// curator_review -> approved | rejected`, with `needs_more_evidence` as an
/// explicit way back.
pub fn transition(from: WorkflowState, to: WorkflowState, actor: Role) -> Result<WorkflowState> {
    use WorkflowState::*;

    let allowed = matches!(
        (from, to),
        (Received, Quarantined)
            | (Quarantined, Triaged)
            | (Quarantined, Rejected)
            | (Triaged, Researching)
            | (Triaged, NeedsMoreEvidence)
            | (Triaged, Rejected)
            | (Researching, ValidationPending)
            | (Researching, NeedsMoreEvidence)
            | (ValidationPending, CuratorReview)
            | (ValidationPending, NeedsMoreEvidence)
            | (CuratorReview, Approved)
            | (CuratorReview, Rejected)
            | (CuratorReview, NeedsMoreEvidence)
            | (NeedsMoreEvidence, Researching)
            | (NeedsMoreEvidence, Rejected)
    );
    if !allowed {
        return Err(Error::Forbidden(format!(
            "transition {} -> {} is not allowed",
            from.as_str(),
            to.as_str()
        )));
    }

    // Approval is a human decision. This check sits here so no caller can route
    // around it by building a different code path.
    if to == Approved && !actor.may_approve() {
        return Err(Error::Forbidden(format!(
            "role '{}' may not approve",
            actor.as_str()
        )));
    }
    if to == Approved && actor.may_sign() {
        return Err(Error::Forbidden(
            "signing is not part of this service".to_string(),
        ));
    }

    Ok(to)
}

/// How many distinct human approvals a publication needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationChannel {
    Preview,
    Candidate,
    Stable,
}

impl PublicationChannel {
    pub fn required_approvals(self) -> usize {
        match self {
            // preview and candidate are opt-in cohorts; one curator is enough
            Self::Preview | Self::Candidate => 1,
            // stable reaches every client, so two distinct humans
            Self::Stable => 2,
        }
    }
}

/// One recorded approval, reduced to what the policy needs.
#[derive(Debug, Clone)]
pub struct Approval {
    pub actor_id: Uuid,
    pub role: Role,
    pub decision: Decision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
    RequestChanges,
}

/// Decide whether a publication may proceed.
///
/// Returns the list of distinct approvers when the requirement is met, so the
/// caller can store exactly who approved.
pub fn decide(channel: PublicationChannel, approvals: &[Approval]) -> Result<Vec<Uuid>> {
    let mut approvers: Vec<Uuid> = approvals
        .iter()
        .filter(|approval| approval.decision == Decision::Approve)
        .filter(|approval| approval.role.may_approve())
        .map(|approval| approval.actor_id)
        .collect();
    approvers.sort();
    approvers.dedup();

    if approvals
        .iter()
        .any(|approval| approval.decision == Decision::Reject)
    {
        return Err(Error::Conflict(
            "an approver rejected this artifact".to_string(),
        ));
    }

    let required = channel.required_approvals();
    if approvers.len() < required {
        return Err(Error::Forbidden(format!(
            "{:?} requires {required} distinct approvals, found {}",
            channel,
            approvers.len()
        )));
    }
    Ok(distinct_approvers(appended_prefix(&approvers, required)))
}

fn appended_prefix(items: &[Uuid], limit: usize) -> &[Uuid] {
    &items[..limit.min(items.len())]
}

fn distinct_approvers(ids: &[uuid::Uuid]) -> Vec<uuid::Uuid> {
    ids.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn human() -> Role {
        Role::Curator
    }

    #[test]
    fn happy_path_reaches_approval() {
        let mut state = WorkflowState::Received;
        for next in [
            WorkflowState::Quarantined,
            WorkflowState::Triaged,
            WorkflowState::Researching,
            WorkflowState::ValidationPending,
            WorkflowState::CuratorReview,
            WorkflowState::Approved,
        ] {
            state = transition(state, next, human()).expect("transition allowed");
        }
        assert_eq!(state, WorkflowState::Approved);
    }

    #[test]
    fn skipping_review_is_rejected() {
        let error = transition(WorkflowState::Researching, WorkflowState::Approved, human())
            .expect_err("must not jump to approved");
        assert!(matches!(error, Error::Forbidden(_)));
    }

    // ADR-0008: an AI worker may analyse but never approve.
    #[test]
    fn ai_worker_cannot_approve() {
        let error = transition(
            WorkflowState::CuratorReview,
            WorkflowState::Approved,
            Role::AiWorker,
        )
        .expect_err("AI must not approve");
        assert!(matches!(error, Error::Forbidden(_)));
    }

    #[test]
    fn analyst_cannot_approve() {
        let error = transition(
            WorkflowState::CuratorReview,
            WorkflowState::Approved,
            Role::Analyst,
        )
        .expect_err("analyst must not approve");
        assert!(matches!(error, Error::Forbidden(_)));
    }

    #[test]
    fn stable_publication_needs_two_distinct_approvers() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();

        // one curator twice is still one person
        let single = vec![
            Approval {
                actor_id: first,
                role: Role::Curator,
                decision: Decision::Approve,
            },
            Approval {
                actor_id: first,
                role: Role::Curator,
                decision: Decision::Approve,
            },
        ];
        assert!(decide(PublicationChannel::Stable, &single).is_err());

        // AI approvals never count
        let with_ai = vec![
            Approval {
                actor_id: first,
                role: Role::Curator,
                decision: Decision::Approve,
            },
            Approval {
                actor_id: second,
                role: Role::AiWorker,
                decision: Decision::Approve,
            },
        ];
        assert!(decide(PublicationChannel::Stable, &with_ai).is_err());

        let both = vec![
            Approval {
                actor_id: first,
                role: Role::Curator,
                decision: Decision::Approve,
            },
            Approval {
                actor_id: second,
                role: Role::Curator,
                decision: Decision::Approve,
            },
        ];
        let approvers = decide(PublicationChannel::Stable, &both).expect("two humans");
        assert_eq!(approvers.len(), 2);
    }

    #[test]
    fn candidate_and_preview_need_one_approval() {
        let one = vec![Approval {
            actor_id: Uuid::new_v4(),
            role: Role::Curator,
            decision: Decision::Approve,
        }];
        assert!(decide(PublicationChannel::Candidate, &one).is_ok());
        assert!(decide(PublicationChannel::Preview, &one).is_ok());
        assert!(decide(PublicationChannel::Stable, &one).is_err());
    }

    #[test]
    fn a_rejection_blocks_publication() {
        let approvals = vec![
            Approval {
                actor_id: Uuid::new_v4(),
                role: Role::Curator,
                decision: Decision::Approve,
            },
            Approval {
                actor_id: Uuid::new_v4(),
                role: Role::Curator,
                decision: Decision::Reject,
            },
        ];
        assert!(matches!(
            decide(PublicationChannel::Stable, &approvals),
            Err(Error::Conflict(_))
        ));
    }
}
