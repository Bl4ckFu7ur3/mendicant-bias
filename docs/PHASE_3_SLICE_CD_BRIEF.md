# Mendicant Bias — Slice C/D Implementation Brief

Status: implementation brief for review; not yet accepted as repository ADRs.
Date: 2026-12-30

## 1. Purpose

Connect authenticated endpoint clients and authorized human reviewers to the PostgreSQL-backed Intelligence API without allowing untrusted client reports or AI output to alter globally published intelligence.

Slice C provides device enrollment, consent enforcement, incident intake, and controlled research-case operations. Slice D provides a read-only feed of approved, sanitized intelligence records.

## 2. Baseline and boundaries

The latest supplied handoff reports `main=df95cfa`, with PR #10 (ADRs/reconciliation) and PR #11 (PostgreSQL model, migration, RLS, workflow) merged. The existing service crate is deliberately outside the endpoint-agent workspace. Preserve that boundary and the agent's small dependency footprint.

The report says slices C and D are missing and there is no HTTP or authentication layer yet. Re-check the actual remote before work; do not assume the reported commit is still HEAD.

Out of scope:
- production deployment or public device enrollment;
- payment/billing/subscriptions;
- signed Protection Bundle creation or distribution;
- arbitrary command execution or automatic production remediation;
- autonomous AI publication, approval, role changes, or signing;
- raw telemetry or full inventories by default.

## 3. Actors and authority

- `device`: submits only consented incident categories; reads public intelligence.
- `analyst`: triages private reports and works research cases within assigned tenant scope.
- `curator`: reviews publication candidates; cannot administer roles.
- `admin`: manages tenants, devices, invitations, and role assignment; cannot approve or publish intelligence.

A stable publication requires two distinct human curator identities. The same principal cannot satisfy both approvals. An admin role alone never grants curator authority. AI workers may create drafts/evidence/validation proposals but cannot approve, sign, publish, or grant roles.

## 4. Device enrollment and authentication decision gate

Do not implement a home-grown OAuth authorization server or custom cryptographic protocol.

Before implementing production token issuance, compare maintained OAuth 2.0/OIDC providers and document whether the chosen provider supports DPoP-bound access tokens and the required device/client enrollment flow. The API resource server must validate DPoP according to RFC 9449 when DPoP is used. If the chosen provider cannot support the required device flow, submit an ADR comparing managed OIDC + mTLS device certificates as the safer MVP alternative. Do not silently downgrade to bearer-only device tokens.

Minimum enrollment properties:
1. A human admin creates a tenant-bound, random, single-use invitation.
2. Only a hash of the invitation secret is stored; the secret has a short expiry and strict attempt limits.
3. The device generates its asymmetric key locally; private key material never leaves the endpoint.
4. Enrollment proves possession of the private key using a fresh server challenge.
5. The resulting device identity is tenant-bound, individually revocable, and auditable.
6. Any issued access token is short-lived and key-bound; token audience, issuer, expiry, scope, and key binding are validated.
7. Device and human identities are separate; device requests cannot assert human roles.

DPoP profile, if selected:
- exactly one `DPoP` proof header;
- `typ=dpop+jwt`; allowlisted asymmetric algorithm only; reject `none` and symmetric algorithms;
- public JWK only (reject private key members);
- validate signature, `htm`, normalized `htu`, `iat`, unique `jti`, `ath` for protected-resource access, and `nonce` when challenged;
- bind proof-key thumbprint to access-token `cnf.jkt`;
- use a shared replay store if multiple API instances are deployed; process-local memory alone is insufficient for a multi-instance deployment;
- behind a reverse proxy, trust forwarded host/proto headers only from explicitly configured proxy addresses; never derive `htu` from attacker-controlled headers.

## 5. Consent model

Consent is not a client-supplied boolean. It is a server-side, versioned authorization record set by an authorized human tenant administrator or explicit device-owner flow that the product can audit.

For each category, record: tenant, device, category, enabled/disabled, consent version, actor, created_at, updated_at, and optional expiry/revocation time. Every accepted incident references the exact active consent version. Missing, disabled, expired, or stale consent rejects the upload.

Initial categories: `security_event`, `process_metadata`, `network_metadata`, `package_inventory`. Do not enable all categories by default. `package_inventory` must remain opt-in and should not be required for incident intake.

## 6. Slice C endpoint contract

All protected endpoints require TLS. Use `application/problem+json` error bodies following RFC 9457. Enforce method allowlists, content-type validation, request-size limits, schema validation, rate limits, and generic externally visible errors that do not leak tenant existence or database details.

### Device endpoints

- `POST /v1/device-enrollments/claim` — exchange one-time invitation and public key for a challenge; no private key accepted.
- `POST /v1/device-enrollments/complete` — prove possession of the enrolled key and finalize enrollment.
- `GET /v1/devices/me/consents` — read server-side consent state for the authenticated device.
- `POST /v1/incidents` — submit one minimized, consented incident; return `202 Accepted` and an opaque incident identifier.

### Human endpoints

- `POST /v1/device-enrollments` — create invitation (admin only).
- `GET /v1/research/cases` — list tenant-visible cases (analyst/curator/admin according to policy).
- `GET /v1/research/cases/{case_id}` — read a case within authorized tenant scope.
- `POST /v1/research/cases/{case_id}/transitions` — transition according to the existing workflow.
- `POST /v1/research/cases/{case_id}/approvals` — record an independent curator approval; never accept an actor ID from the request body as authority.
- `PUT /v1/admin/devices/{device_id}/consents/{category}` — admin changes the server-side consent record.
- `POST /v1/admin/devices/{device_id}/revoke` — revoke a device; invalidate tokens/credentials promptly.

The implementation agent may adjust paths to repository conventions, but must update OpenAPI, tests, and docs together and explain any deviation.

### Incident intake semantics

1. Authenticate device; derive tenant and device from credentials, never request JSON.
2. Verify active server-side consent for the category and its version.
3. Enforce payload schema and hard body limit (initial ceiling 64 KiB; justify any change).
4. Validate event timestamps and bound clock skew; preserve observed time separately from server receipt time.
5. Redact/normalize before persistence; reject fields outside the allowlist.
6. Use a tenant-scoped idempotency key (unique constraint); same key + same body returns prior result; same key + different body returns conflict.
7. Dedupe only within tenant; never reveal cross-tenant duplicates.
8. Persist to private incident schema only, initial status `quarantined` or `received` per existing workflow.
9. Create/link research case without publishing it.
10. Append an audit event. Do not log the raw body or sensitive indicators.

Never accept shell commands, executable payloads, scripts, binaries, full packet captures, or arbitrary file uploads in this MVP.

## 7. Research workflow and approvals

Use the existing `workflow.rs` transition rules as the source of truth. Do not duplicate or fork state logic in HTTP handlers.

A transition request contains only target state and a bounded rationale/reference. The server derives actor, tenant, and role from validated identity. Each transition writes an immutable audit event.

Approval requirements:
- curator role, active account, same tenant/case access;
- two unique human principal IDs;
- no self-approval of one's own research submission where author is known;
- admin is not implicitly curator;
- AI service principals cannot approve;
- publication occurs only after both approvals and curator policy checks;
- approval and publication are one transaction or use an explicit state machine preventing partial publication.

## 8. Slice D read-only feed

Endpoints:
- `GET /v1/intelligence/records`
- `GET /v1/intelligence/records/{record_id}`

Only records in the approved/published state are visible. Never serialize ORM/database models directly. Use a dedicated public response DTO allowlist.

Never expose tenant_id, device_id, raw incident ID, private evidence, submitter identity, internal notes, unapproved case metadata, or private timestamps that can identify an organization.

Cursor pagination:
- stable sort `(published_at DESC, id DESC)`;
- cursor is opaque, integrity-protected, bound to relevant query parameters, and versioned;
- bounded page size (default 50, maximum 100);
- reject malformed/tampered cursors;
- ensure pagination has no duplicates or skipped rows when new records are published;
- ETag/If-None-Match may be added after correctness tests.

Public feed records include record ID, schema version, published_at, title/summary, affected product/version data where safe, applicability, confidence/rationale, sources/provenance, validity/staleness, and supersedes/revokes references. Do not expose private evidence.

Transport TLS and DPoP authenticate the source/connection; neither is a digital signature over the record. Do not claim records are cryptographically signed until a separate signing design is implemented.

## 9. Database invariants

- Runtime DB role is not superuser and does not own protected tables.
- Tenant context is set transaction-locally and derived only from verified identity.
- RLS must use `USING` and `WITH CHECK` for tenant data writes.
- Missing/empty tenant context fails closed.
- Connection-pool reuse must not leak tenant context; use transaction-local settings and tests that reuse a connection across tenants.
- Public feed query must use a dedicated published view/DTO and tests proving private columns never appear.
- Migrations use a separate privileged role from runtime traffic.

## 10. Error, abuse, and operational handling

- RFC 9457 problem details (`application/problem+json`).
- 400/401/403/404/409/413/415/422/429/500 responses with stable problem types.
- Do not reveal whether another tenant's object exists; use consistent 404/403 policy where appropriate.
- Bound body, header, pagination, query, and response sizes.
- Rate-limit per device, tenant, and sensitive route.
- Avoid logging tokens, DPoP proofs, invitation secrets, raw incident bodies, or private evidence.
- Add request correlation ID; ensure it contains no user/device data.
- Apply timeouts to DB queries and external identity-provider calls.

## 11. Pull request order

PR C: secure enrollment/auth integration, consent, incident intake, research endpoints.

Only after PR C is merged and reviewed, create PR D: public read-only intelligence feed.

Use a feature branch for each PR. Re-check remote main before every push. No force-push and no direct unreviewed changes to main.

## 12. Required tests

At minimum, test:
- invitation expiry, reuse, brute-force rate limiting;
- key-possession proof and key rotation/revocation;
- DPoP signature/typ/alg/htm/htu/iat/jti/ath/nonce and replay behavior if DPoP is selected;
- forwarded-header spoofing;
- missing/disabled/stale consent;
- tenant and device identity derived only from credentials;
- oversized/unknown JSON fields/content-type failures;
- idempotent retry and same-key-different-body conflict;
- cross-tenant isolation for incident, case, approvals, and consent;
- workflow invalid transitions;
- admin cannot approve; AI cannot approve; same curator cannot approve twice;
- publication impossible before two distinct approvals;
- feed excludes every private field;
- cursor tampering, pagination stability, duplicate/no-skip tests;
- pooled connection tenant-context leakage;
- secrets and sensitive-data log scanning.

Use a non-superuser DB role in RLS integration tests.

## 13. Reporting

After PR C and PR D, report separately:
- exact commits and PR URLs;
- auth/identity provider choice and relevant ADR;
- endpoint and OpenAPI changes;
- consent behavior;
- incident storage and quarantine behavior;
- approval invariants;
- public DTO allowlist;
- database roles and RLS proof;
- test count and all failures;
- GitHub Actions links;
- open risks and what is deliberately not implemented.

Do not claim production-ready authentication, deployment, signed bundles, or public service operation without separate validation and approval.</WritingBlock>
