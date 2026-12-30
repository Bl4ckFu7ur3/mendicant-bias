# Phase 3 — Slice C/D blueprint integration

**Date:** 2026-12-30 · **Baseline:** `main` = `fd3f321`
**Blueprint:** `mendicant-bias-slice-cd-blueprint.zip` — the archive itself was
**not delivered**, only its SHA-256 (`8cb84dab…dbcd`) and four extracted files.
Checked before use, as instructed.

## What was delivered and what was missing

| File | Status |
|---|---|
| `openapi.yaml` | delivered, 473 lines, 13 paths |
| `SLICE_C_D_IMPLEMENTATION_BRIEF.md` | delivered |
| `DEVICE_AUTH_AND_CONSENT_PROFILE.md` | delivered |
| `SECURITY_AND_ACCEPTANCE_MATRIX.md` | delivered |
| `incident-report.create.schema.json` | **not delivered** — rebuilt from the brief and the model |
| `incident-report.accepted.schema.json` | **not delivered** — rebuilt |
| `pagination-page.schema.json` | **not delivered** — rebuilt |
| `intelligence-record.public.schema.json` | **not delivered** — rebuilt |

The four schemas are referenced by `$ref` from the OpenAPI document. Without them
the contract cannot be validated at all, so they were reconstructed from
`SLICE_C_D_IMPLEMENTATION_BRIEF.md` §5/§6 and the existing model in
`services/intelligence-api/src/model.rs`. They must be reviewed against the
original archive before they are treated as the blueprint's intent.

## Three real defects in the delivered contract

`scripts/validate_openapi.py` runs a real 3.1 validator, not a YAML parser. Three
errors, none of which a YAML check would have found:

1. **`schemas:` sat at the top level instead of under `components`.**
   All twelve schema definitions were unreachable: every
   `$ref: '#/components/schemas/…'` pointed into nothing. The document parsed
   fine, so a YAML-only check would have passed a contract that could not resolve
   a single schema.
2. **`bearerFormat` on `scheme: DPoP`.** OpenAPI 3.1 allows `bearerFormat` only
   for `scheme: bearer`. DPoP is its own scheme (RFC 9449 sends
   `Authorization: DPoP <token>`). Removed; the explanation moved into
   `description`.
3. **External `$ref`s resolved to nothing.** The references pointed at
   `../schemas/…`, which does not exist in this repository layout, and the
   validator had no base URI. References now point at
   `../../schemas/{incidents,common,intelligence}/…` and the validator passes a
   base URI. Deviation from the blueprint layout, recorded here as required.

After the fixes: `valid OpenAPI 3.1.2`. The check is wired into `make check` and
the CI workflow, so this cannot silently regress.

## Endpoints in the contract

| Path | Purpose |
|---|---|
| `POST /v1/device-enrollments` | human admin creates a single-use invitation |
| `POST /v1/device-enrollments/claim` | device exchanges invitation + public key for a challenge |
| `POST /v1/device-enrollments/complete` | device proves key possession, enrollment finalised |
| `GET /v1/devices/me/consents` | device reads its server-side consent state |
| `PUT /v1/admin/devices/{id}/consents/{category}` | admin sets consent (server-side, versioned) |
| `POST /v1/admin/devices/{id}/revoke` | revoke a device |
| `POST /v1/incidents` | minimized, consented incident; `202` + opaque receipt |
| `GET /v1/research/cases` · `/{id}` | case list and detail within tenant scope |
| `POST /v1/research/cases/{id}/transitions` | state machine transitions |
| `POST /v1/research/cases/{id}/approvals` | independent curator approval |
| `GET /v1/intelligence/records` · `/{id}` | read-only approved feed |

## Status — what is implemented and what is not

| Slice | State |
|---|---|
| C — enrollment, consent, incident intake, research API | **not implemented.** Contract, schemas and acceptance matrix are in place; the service still has no HTTP layer. |
| D — read-only feed | **not implemented.** Depends on C being merged and reviewed, per the brief. |

What exists today is the data foundation from PR #11 (schemas, RLS, workflow
rules) plus this validated contract. No endpoint answers a request yet, and
nothing here is deployed or approved for production.

## Acceptance matrix

`docs/PHASE_3_ACCEPTANCE_MATRIX.md` defines 16 invariants (C-01 … C-16) plus the
feed checks. They are the test list for the implementation, not a claim about
current behaviour. The matrix's own closing line applies: passing it is not a
production approval.


## Reconciliation with the confirmed schemas (2026-12-30, second supplement)

The partner agent delivered `mendicant-bias-slice-cd-decision-supplement.zip`
(SHA256 `9c7b4d25…dea6`, verified), which contains the four schema files that
were missing from the first handoff. **My reconstruction was wrong in substance,**
not just in detail. The originals replaced it in `schemas/`; this section records
what differed so nothing changes silently.

### incident-report.create

| Field | Confirmed schema | My reconstruction | Effect |
|---|---|---|---|
| `schema_version` | `const "1.0"` | pattern `^\d+\.\d+\.\d+$` | incompatible: our documents would have been rejected |
| `occurred_at` | single timestamp | `event_window {from,to}` | different meaning; the model now carries `occurred_at` |
| `summary` | required, 1…2000 chars | absent | required field was missing entirely |
| `client_event_id` | 16…128, pattern | absent | idempotency key was missing |
| `indicators.packages` | **objects** (name/version/ecosystem) | plain strings | type mismatch: parsing would have failed |
| `indicators.hashes` | `^(sha256:)?[0-9a-f]{64}$` | 32…128 hex | too permissive |
| `source_confidence` | absent | required | field does not exist in the contract |
| `client_rule` | absent | optional | field does not exist in the contract |

Model and migration were corrected accordingly (`migrations/0002_slice_c.sql`):
`occurred_at`, `summary`, `client_event_id`, `consent_version` added;
`event_window_*`, `source_confidence`, `client_rule` and the old jsonb `consent`
column dropped. The change is additive because 0001 is already applied in CI —
rewriting an applied migration is how environments silently diverge.

### incident-report.accepted

`deduplicated` (confirmed) vs. my `duplicate`. Renamed, same semantics.

### pagination-page

Confirmed shape nests the cursor state in a `page` object
(`page.next_cursor`, `page.has_more`, `page.limit`); my version had them flat plus
a `page_size`. The nested shape is now authoritative.

### intelligence-record.public

The confirmed schema is smaller and more editorial than my projection: it carries
`title`, `summary`, `status`, `supersedes`, `revocation_reason`, `published_at`,
`valid_until`, `provenance`, `confidence` — and **not** `product`,
`version_scope`, `valid_from`, `modified_at` or `freshness`. My version described
a vulnerability record; the confirmed one describes a published intelligence item.
The database column set in `public_intel.intelligence_record` still reflects my
older projection and must be reconciled before Slice D produces records.

### Not yet reconciled

- `public_intel.intelligence_record` columns vs. the confirmed public schema
  (own migration, Slice D).
- `docs/PHASE_3_ACCEPTANCE_MATRIX.md` invariants C-04 (DPoP) is moot for the MVP
  after ADR-0011; it stays listed as a later-phase requirement.

## Deviations from the blueprint

| Deviation | Reason |
|---|---|
| Schema files live under `schemas/{incidents,common,intelligence}/` | repository layout; the references were updated together with the docs |
| `schemas:` moved under `components` | the document was structurally invalid otherwise |
| `bearerFormat` removed from the DPoP scheme | OpenAPI 3.1 forbids it for non-bearer schemes |
| Four schema files reconstructed | they were not part of the delivery |
