# Phase 3 — Intelligence Network MVP Execution Plan

> **Adopted from the Phase 3 blueprint** (SHA256 `6fa34e87…e60be0`) on 2026-12-30. Implementation plan, not a deployment authorization. Conflicts with `PHASE_3_ARCHITECTURE.md` are resolved in `PHASE_3_RECONCILIATION.md`.


**Status:** Proposed implementation plan; not a production deployment authorization.
**Prerequisite:** Review and resolve `PHASE_3_DECISIONS_DRAFT.md` against the repository's `PHASE_3_ARCHITECTURE.md`.

## Goal

Build the smallest safe backend foundation that can receive privacy-minimized incident reports and serve reviewed public intelligence, while preserving the open-source client's local protection independence.

## Explicit non-goals for this MVP

- No production deployment.
- No broad autonomous AI research execution.
- No automatic publication of incoming reports.
- No executable remote commands or remote remediation.
- No production protection-bundle signing or network-wide rollout.
- No subscription billing or paywall on local protection.
- No central upload of full package inventories by default.

## Suggested technical shape

The repository agent must inspect current dependencies and existing conventions before selecting frameworks. Prefer a small Rust service if consistent with the repository; use PostgreSQL migrations and a versioned OpenAPI contract. Keep API, domain logic, persistence and worker interfaces separate. Do not introduce a message broker, Kubernetes or microservices unless a measured requirement justifies them.

Suggested repository locations (create only when implementing a real component):

- `services/intelligence-api/` — HTTP API and authentication boundary.
- `services/incident-intake/` — validation, minimization and quarantine workflow; may initially be a module in the API to avoid premature service splitting.
- `schemas/intelligence/` — versioned public intelligence schemas.
- `schemas/incidents/` — minimized private incident report schemas.
- `migrations/` — database schema and RLS policies.
- `tests/integration/` — tenant isolation, workflow and API tests.

## MVP vertical slice

### Slice 1 — Data contracts and migrations

Define versioned schemas for:

- `Device` (opaque device ID, tenant ID, public-key fingerprint, client version, status; no hostname by default).
- `IncidentReport` (report ID, tenant ID, category, event window, minimized indicators, source confidence, client rule/version metadata, consent flags, status).
- `ResearchCase` (case ID, linked report IDs, evidence references, assigned role, state, analyst notes metadata).
- `IntelligenceRecord` (public ID, type, affected product/version scope, source provenance, confidence, valid-from/modified/expiry, review state).
- `ApprovalEvent` (actor, role, action, object digest, timestamp; immutable append-only semantics).
- `AuditEvent` (security-relevant access and state transitions; never include secrets or raw payloads).

Use explicit schema versions and forward-compatible validation. Do not make raw incident payloads part of public-intelligence tables.

### Slice 2 — Authentication and authorization

Before accepting real client data, define and test:

- Separate human identities and device identities.
- Per-device credentials; no shared fleet-wide secret.
- Short-lived authorization and revocation/rotation lifecycle.
- Role-based access for `device`, `analyst`, `curator`, `admin`.
- Least-privilege service identities for research workers.
- Rate limits, payload limits, replay protection and request audit.

Development-mode test credentials must be clearly isolated and impossible to enable accidentally in production configuration.

### Slice 3 — Incident intake quarantine

Implement an opt-in incident submission endpoint that:

1. Validates schema and size limits.
2. Enforces per-category consent.
3. Applies minimization/redaction before persistence where possible.
4. Rejects secrets and unnecessary personal data.
5. Stores reports as private, tenant-scoped, untrusted submissions.
6. Deduplicates using normalized non-sensitive fields.
7. Places reports in `received`/`quarantined` state.
8. Never publishes or modifies global rules automatically.

Malformed, excessive or unauthenticated submissions must be rejected with safe errors and audited metadata.

### Slice 4 — Human review workflow

Implement explicit states such as:

`received -> quarantined -> triaged -> researching -> validation_pending -> curator_review -> approved | rejected | needs_more_evidence`

Only authorized humans may approve global publication. Enforce two-person review for stable/global intelligence. AI workers may create draft analysis and attach evidence references, but cannot transition a case to approved, create signatures or alter approval history.

### Slice 5 — Read-only public intelligence API

Serve only records that have passed the review workflow. Provide cursor-based pagination, explicit schema version, `modified_at`, provenance, confidence and freshness state. Do not include private incident metadata, tenant IDs, device identifiers or raw evidence.

Initial endpoints should be minimal and documented in OpenAPI. Do not expose a database interface to clients.

## Security and privacy acceptance tests

- Cross-tenant isolation enforced at API and database level.
- Device cannot read another tenant's report.
- Public feed cannot expose private/raw incident data.
- AI worker cannot approve or sign.
- One curator cannot satisfy a two-person approval requirement.
- Consent is checked per incident category.
- Payload and rate limits enforced.
- Replay and duplicate submissions handled safely.
- Secrets and known sensitive fields are rejected or redacted.
- Retention/purge behavior is deterministic and auditable.
- API responses reveal no stack traces, SQL, credentials or internal paths.
- Local client remains functional if the backend or subscription service is unavailable.

## Delivery sequence

1. Architecture reconciliation and ADRs.
2. Threat model update and data-flow review.
3. Schema/OpenAPI design and migration review.
4. Authentication/authorization skeleton with tests.
5. Incident intake quarantine vertical slice.
6. Human review workflow.
7. Read-only public intelligence feed.
8. CI, dependency and security checks.
9. Independent review before any staging deployment.

Each slice should be a separate pull request or clearly isolated commit series. Keep `main` protected; no force-push.

## Definition of done

The MVP is complete only when all acceptance tests pass, CI is green, docs match code, data separation has been independently reviewed, and the deployment remains disabled pending owner approval. A successful build alone does not establish operational security.
