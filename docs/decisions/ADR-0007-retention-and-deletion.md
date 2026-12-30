# ADR-0007: Retention and deletion

**Status:** Proposed — the periods are engineering proposals and must be
confirmed by a privacy/legal review before production use.

## Context

`PHASE_3_ARCHITECTURE.md` proposed 90 days for raw reports; the Phase 3 blueprint
proposes 30. Retention drives storage cost, breach impact and deletion complexity.

## Decision (provisional periods)

| Data class | Period | Basis |
|---|---:|---|
| Raw incident payload | **30 days** | most sensitive class; the MVP derives nothing long-term from it |
| Minimized incident record | 180 days after case closure | needed to retrace a published decision |
| Published intelligence | until superseded or revoked | provenance and lifecycle must stay explainable |
| Audit events | 365 days | accountability, no payloads stored |
| Device inventory on the server | none by default | stays local; upload only for an explicitly enabled feature |

Rules:

1. Periods are configuration with documented upper bounds, not hard-coded
   constants.
2. Deletion removes or irreversibly anonymises eligible private data and keeps
   only the minimum non-identifying facts needed to explain a published decision.
3. Every purge writes an audit event that names counts and the rule applied —
   never the deleted content.
4. A purge must never touch `public_intel` rows that were already approved.

## Why provisional

These numbers are not legal advice and make no claim about GDPR or any other
regime. They are conservative defaults that can be shortened without breaking
code; lengthening them requires a new decision.

## Verification

`tests/integration/retention.rs`: purging expired raw evidence removes only raw
evidence, leaves approved intelligence intact, and writes one audit event.
