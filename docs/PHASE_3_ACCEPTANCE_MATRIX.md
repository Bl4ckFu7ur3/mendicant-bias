# Slice C/D Security and Acceptance Matrix

## Required security invariants

| ID | Invariant | Required evidence |
|---|---|---|
| C-01 | Tenant/device identity comes only from validated credentials | Cross-tenant integration tests; body tenant spoof rejected |
| C-02 | Enrollment invitations are single-use, tenant-bound, expiring, and stored hashed | expiry/replay/brute-force tests |
| C-03 | Device private keys never reach the API | schema rejects private JWK fields; request-log scan |
| C-04 | DPoP is RFC 9449 conformant if selected | typ/alg/jwk/htm/htu/iat/jti/ath/nonce/replay tests |
| C-05 | No home-grown OAuth AS or custom crypto | ADR identifies maintained provider/library and support status |
| C-06 | Consent is server-side, category-specific, versioned, revocable | absent/disabled/stale/expired consent tests |
| C-07 | Incident payloads are minimized and bounded | 64 KiB initial ceiling, allowlist schema, 413 tests |
| C-08 | Incident reports are private and quarantined | tests prove no direct feed visibility |
| C-09 | Idempotency is tenant-scoped | same key/body returns same receipt; same key/different body returns 409 |
| C-10 | Workflow transitions use existing state machine | invalid transition tests |
| C-11 | Two distinct human curators required for publication | same-person, admin-only, AI-service and one-approval tests |
| C-12 | Public feed exposes only explicit public DTO fields | schema/serialization tests with secret/private sentinel fields |
| C-13 | Cursor pagination is tamper-resistant and stable | tamper, query-binding, duplicate/no-skip tests |
| C-14 | RLS is tested as non-superuser | pooled connection tenant-switch test; cross-tenant read/write tests |
| C-15 | Logs contain no tokens, DPoP proofs, invitation secrets, or raw incident bodies | captured-log tests and secret scanning |
| C-16 | Reverse-proxy URL reconstruction is trust-configured | spoofed forwarded-header tests |

## Suggested status codes

- `202` incident accepted into private intake/quarantine.
- `400` malformed request.
- `401` missing/invalid identity or proof.
- `403` authenticated principal lacks permission/consent.
- `404` resource absent or intentionally concealed across tenants.
- `409` idempotency conflict, invitation already used, or invalid concurrent transition.
- `413` body too large.
- `415` unsupported media type.
- `422` schema/semantic validation failure.
- `429` rate limit exceeded (include `Retry-After` where appropriate).
- `500` generic server error without SQL or internal detail.

Errors should use RFC 9457 `application/problem+json`.

## Slice D public feed checks

The feed must not include `tenant_id`, `device_id`, private incident IDs, submitter identity, raw evidence, internal notes, or unapproved research information. Do not serialize database models directly. Use an explicit allowlisted response DTO.

Cursor: opaque, integrity-protected, versioned, bound to query parameters; stable ordering `(published_at DESC, id DESC)`; default 50 and maximum 100 items.

## Release boundaries

Passing this matrix is not production deployment approval. Public enrollment, signed protection bundle distribution, production key custody, and automatic remediation remain out of scope.
