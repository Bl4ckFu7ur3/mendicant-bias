# Phase 3 — Trust Contract

> **Adopted from the Phase 3 blueprint** (SHA256 `6fa34e87…e60be0`) on 2026-12-30. These invariants are binding for the MVP; the production blockers at the end remain open.


This document defines security invariants for the Intelligence Network MVP.

## Trust domains

1. **Endpoint domain:** client agent and local operator policy. The client owns its private key and local evidence. It does not trust incoming reports or bundles merely because they came from the network.
2. **Intake domain:** authenticated API boundary. All client submissions are untrusted input and remain private/quarantined until reviewed.
3. **Research domain:** workers may read only assigned, minimized cases. Their outputs are proposals with provenance, not authoritative facts.
4. **Validation domain:** isolated test workers check claims and defensive rules. They have no production credentials and cannot publish.
5. **Curator domain:** authorized human reviewers approve public intelligence. Critical/global release requires two distinct approvers.
6. **Publication domain:** only approved, schema-valid, provenance-bearing public records are exposed through read-only APIs.
7. **Signing domain:** separate from API/database and unavailable to AI workers. Signing is disabled until key custody, rotation, revocation and recovery are reviewed.
8. **Billing domain:** isolated from local-agent enforcement and public protection data. Subscription state cannot disable local protection or free baseline intelligence access.

## Data-flow invariants

- Raw incident reports never flow directly into the public intelligence feed.
- Private tenant data is never queryable through public-feed roles.
- Data minimization and consent are enforced before persistence/processing where possible.
- Device credentials are unique per device and revocable; never use a shared fleet secret.
- Every material state transition is attributable and auditable.
- AI identities cannot approve, publish or sign.
- Signatures establish integrity and origin, not truth.
- Unknown, stale or uncorroborated information must remain visibly uncertain.
- Clients keep last-known-good local intelligence and do not equate loss of connectivity with safety.
- No server-side action may execute arbitrary commands on clients.

## Production blockers

The following require explicit review before production deployment: tenant-isolation design, retention periods, identity lifecycle, key custody and recovery, abuse/rate controls, incident privacy review, backup/restore, monitoring, incident response, and independent security review.
