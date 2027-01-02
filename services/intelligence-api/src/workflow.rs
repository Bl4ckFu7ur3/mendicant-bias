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
    /// The human behind the certificate.
    ///
    /// The two-person rule is about people, not certificates: one operator holding two
    /// certificates is still one curator. `decide` therefore counts this, and `actor_id` is kept
    /// only for diagnostics.
    pub person_id: Uuid,
    pub role: Role,
    pub decision: Decision,
    /// The review round the decision belongs to. A decision from an earlier round is
    /// history, not a vote.
    pub review_round: i32,
    /// The artifact digest the approver actually reviewed. An approval must never count
    /// for a different version of the case than the one it named.
    pub object_digest: String,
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
pub fn decide(
    channel: PublicationChannel,
    current_round: i32,
    artifact_digest: &str,
    approvals: &[Approval],
) -> Result<Vec<Uuid>> {
    // Only decisions of the *open* round, for *this* artifact, are votes. Everything
    // else is history: an approval for a previous version of the case cannot be replayed
    // onto a changed one, and a rejection from an earlier round cannot block a new one.
    let current: Vec<&Approval> = approvals
        .iter()
        .filter(|approval| approval.review_round == current_round)
        .filter(|approval| approval.object_digest == artifact_digest)
        .collect();

    if current
        .iter()
        .any(|approval| approval.decision == Decision::Reject)
    {
        return Err(Error::Conflict(
            "an approver rejected this artifact in the current review round".to_string(),
        ));
    }

    let mut approvers: Vec<Uuid> = current
        .iter()
        .filter(|approval| approval.decision == Decision::Approve)
        .filter(|approval| approval.role.may_approve())
        .map(|approval| approval.person_id)
        .collect();
    approvers.sort();
    // `dedup` only removes *consecutive* duplicates: for a sequence A, B, A it leaves two
    // entries. The two-person rule would then count one person twice, which is the opposite of
    // what it is for. Sorting first makes the dedup total. This was here before the person
    // change - the old code compared certificate ids, so a curator could approve twice in an
    // order that counted as two.
    approvers.sort_unstable();
    approvers.dedup();

    let required = channel.required_approvals();
    if approvers.len() < required {
        return Err(Error::Forbidden(format!(
            "{:?} requires {required} distinct approvals for round {current_round}, found {}",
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

    fn approval(actor: Uuid, decision: Decision, round: i32, digest: &str) -> Approval {
        Approval {
            actor_id: actor,
            person_id: actor,
            role: Role::Curator,
            decision,
            review_round: round,
            object_digest: digest.to_string(),
        }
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
        let digest = "sha256:abc";
        let round = 1;

        // one curator twice is still one person
        let single = vec![
            approval(first, Decision::Approve, round, digest),
            approval(first, Decision::Approve, round, digest),
        ];
        assert!(decide(PublicationChannel::Stable, round, digest, &single).is_err());

        // AI approvals never count
        let with_ai = vec![
            approval(first, Decision::Approve, round, digest),
            Approval {
                actor_id: second,
                person_id: second,
                role: Role::AiWorker,
                decision: Decision::Approve,
                review_round: round,
                object_digest: digest.to_string(),
            },
        ];
        assert!(decide(PublicationChannel::Stable, round, digest, &with_ai).is_err());

        let both = vec![
            approval(first, Decision::Approve, round, digest),
            approval(second, Decision::Approve, round, digest),
        ];
        let approvers =
            decide(PublicationChannel::Stable, round, digest, &both).expect("two humans");
        assert_eq!(approvers.len(), 2);
    }

    #[test]
    fn candidate_and_one_approval_is_enough() {
        let digest = "sha256:abc";
        let one = vec![approval(Uuid::new_v4(), Decision::Approve, 1, digest)];
        assert!(decide(PublicationChannel::Candidate, 1, digest, &one).is_ok());
        assert!(decide(PublicationChannel::Preview, 1, digest, &one).is_ok());
        assert!(decide(PublicationChannel::Stable, 1, digest, &one).is_err());
    }

    #[test]
    fn a_rejection_blocks_only_its_own_round() {
        let digest = "sha256:abc";
        let approvals = vec![
            approval(Uuid::new_v4(), Decision::Approve, 1, digest),
            approval(Uuid::new_v4(), Decision::Reject, 1, digest),
        ];
        assert!(matches!(
            decide(PublicationChannel::Stable, 1, digest, &approvals),
            Err(Error::Conflict(_))
        ));
    }

    // The finding that started this: an approval for one artifact version must never
    // count for another.
    #[test]
    fn approvals_for_a_different_digest_do_not_count() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let mixed = vec![
            approval(first, Decision::Approve, 1, "sha256:old"),
            approval(second, Decision::Approve, 1, "sha256:new"),
        ];
        // asking for the new digest finds only one vote, not two
        assert!(decide(PublicationChannel::Stable, 1, "sha256:new", &mixed).is_err());
        // asking for the old one likewise
        assert!(decide(PublicationChannel::Stable, 1, "sha256:old", &mixed).is_err());
    }

    // A rejection from a closed round must not block the new one.
    #[test]
    fn a_stale_rejection_does_not_block_a_new_round() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let digest = "sha256:new";
        let approvals = vec![
            approval(first, Decision::Reject, 1, "sha256:old"),
            approval(first, Decision::Approve, 2, digest),
            approval(second, Decision::Approve, 2, digest),
        ];
        let approvers = decide(PublicationChannel::Stable, 2, digest, &approvals)
            .expect("the old rejection belongs to round 1 and must not block round 2");
        assert_eq!(approvers.len(), 2);
    }

    // Old approvals do not carry over into a new round.
    #[test]
    fn approvals_from_a_closed_round_do_not_count() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let digest = "sha256:same";
        let approvals = vec![
            approval(first, Decision::Approve, 1, digest),
            approval(second, Decision::Approve, 1, digest),
        ];
        assert!(
            decide(PublicationChannel::Stable, 2, digest, &approvals).is_err(),
            "two approvals from round 1 must not satisfy round 2"
        );
    }
}
