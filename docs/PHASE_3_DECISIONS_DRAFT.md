# Phase 3 — Architecture Decisions Draft

> **Reference only.** Superseded by ADR-0006 … ADR-0010 in `docs/decisions/`. Kept so the original proposal stays traceable.


**Status:** Proposed; requires repository-agent review and project-owner acceptance before production use.
**Companion:** `docs/PHASE_3_ARCHITECTURE.md` in the repository.

This draft turns the five open decisions identified in the Phase 2 gate report into concrete, conservative defaults. It does not silently override existing ADRs.

## D-01 — Tenant and data separation

### Proposal

Use a shared PostgreSQL deployment with strict logical separation and explicit authorization boundaries:

- `public_intel`: reviewed, globally shareable intelligence only.
- `tenant_data`: device registrations, tenant-private incident submissions and private case material.
- `audit`: append-only security and approval events, without unnecessary raw payloads.

Every tenant-owned row carries a non-null `tenant_id`. Enforce tenant scoping in the service layer and PostgreSQL row-level security (RLS) as defense in depth. Database roles for public-feed reads, incident intake, analyst review, curator approval and migrations must be distinct and least-privileged.

Raw incident submissions must never be directly readable from the public-intelligence API. A report becomes globally shareable only after normalization, privacy review, corroboration where appropriate, and explicit curator approval. AI workers receive only the minimum case data needed for their task and cannot approve, publish or sign.

### Required tests

- Cross-tenant read/write attempts fail at API and database layers.
- A device credential cannot read another device's incidents or another tenant's private cases.
- Public feed queries cannot return raw incident submissions or private metadata.
- Analyst and curator permissions are tested separately.

## D-02 — Retention and deletion

### Proposed defaults (subject to privacy/legal review)

| Data class | Proposed default | Notes |
|---|---:|---|
| Raw incident payload / optional evidence | 30 days | Short-lived; collect only by explicit opt-in; purge job and deletion audit required. |
| Minimized incident record under investigation | 180 days after case closure | Extend only with documented case reason and access controls. |
| Published, sanitized intelligence | Until superseded or revoked | Keep provenance and lifecycle history; do not retain raw evidence with it. |
| Security/audit events | 365 days | Store action, actor, object, timestamp and decision; avoid secrets and raw payloads. |
| Device inventory snapshots on server | Off by default | Prefer local inventory; upload only scoped facts needed for an explicitly enabled feature. |

Retention must be configurable by deployment policy, with documented upper bounds and deletion behavior. A deletion request must remove or irreversibly anonymize eligible private data while preserving only the minimum non-identifying integrity/audit facts needed to explain published decisions.

These periods are engineering proposals, not legal advice or a claim of GDPR compliance. The repository must mark them provisional pending a privacy/legal review.

### Required tests

- Expired raw evidence is purged by a deterministic retention job.
- Purging does not accidentally delete a sanitized published advisory.
- Deletion and retention actions produce audit events without copying the deleted payload.

## D-03 — Signing and release trust

### Proposal

Protection bundles are **out of scope for the first backend MVP**. Before distribution is enabled, implement a documented trust chain:

1. Offline root trust key used only to authorize/rotate release keys.
2. Separate release-signing keys held outside the API/database process, preferably hardware-backed or in a dedicated signing service.
3. Ed25519 signatures over a canonical, deterministic manifest that includes bundle digest, schema version, sequence, channel, target scope, creation time, expiry and signing-key ID.
4. Two distinct human curator approvals for stable/global releases. AI agents may prepare candidates and evidence but may not approve or sign.
5. Public keys, rotation, revocation, compromise response and client trust-store updates documented before any production bundle is sent.

A signature proves origin and integrity, not correctness or safety. Validation evidence and approval records remain separate from cryptographic verification.

### Required tests before distribution

- Tampered payload, unknown key, revoked key, invalid signature, wrong target, expired bundle and replayed sequence are rejected.
- One curator cannot satisfy the two-person approval rule.
- AI service identities have no signing permission.

## D-04 — Release channels

### Proposal

Define four channels:

- `preview`: opt-in for developers and test systems; may contain experimental rules.
- `candidate`: opt-in validation cohort; requires test evidence and curator approval.
- `stable`: default client channel; requires two-person human approval, successful validation and a complete manifest.
- `revoked`: lifecycle state used to block a compromised or unsafe artifact; it is not an install channel.

A client must not silently move to a less conservative channel. Channel changes require a local administrator action and must be visible in the client configuration and UI. Stable distribution is staged by cohorts with stop conditions and health monitoring.

No channel can bypass signature verification, expiry, target checks or local policy.

## D-05 — Rollback and anti-downgrade

### Proposal

Use monotonic per-channel sequence numbers and anti-replay state.

- Clients reject a sequence lower than the highest accepted sequence, except during an explicitly authorized recovery procedure.
- A rollback is published as a **new higher-sequence bundle** whose content restores a prior known-good rule set; sequence numbers never move backwards.
- Clients retain the current and previous known-good bundle locally.
- If a new bundle fails local validation or causes a health regression, the client can revert locally to the previous known-good content while reporting the failed sequence. The server then pauses the rollout and can publish a corrective higher-sequence bundle.
- Revocation takes precedence over cached availability. A revoked key or bundle cannot be re-enabled by replaying an old manifest.

### Required tests

- Replay and downgrade rejected.
- Corrective higher-sequence rollback accepted.
- Revoked bundle rejected even if cached.
- Offline client behavior is explicit: retain last-known-good rules, show staleness, and never treat missing updates as evidence of safety.

## Decision status

The five proposals above are not yet accepted. The repository agent must:

1. Compare them with `docs/PHASE_3_ARCHITECTURE.md` and existing ADRs.
2. Record conflicts and implementation implications.
3. Create one ADR per accepted decision or revise this draft.
4. Keep production rollout and signing disabled until human project-owner approval.
