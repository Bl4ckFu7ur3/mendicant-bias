# ADR-0006: Multi-tenancy and data isolation from day one

**Status:** Accepted (owner directive, 2026-12-30) · **Supersedes:** the open
question 1 in `docs/PHASE_3_ARCHITECTURE.md`

## Context

The Phase 3 architecture left open whether the backend serves one organisation or
several. Incident reports, research cases and audit events are tenant-private
from the first row they ever store; retrofitting `tenant_id` later means a
migration plus a review of every query that could leak across the boundary.

## Decision

One shared PostgreSQL deployment with three schemas and mandatory tenant scoping.

| Schema | Content | Who may read |
|---|---|---|
| `public_intel` | reviewed, shareable intelligence records | public feed role |
| `tenant_data` | devices, incident reports, research cases | tenant-scoped roles only |
| `audit` | approval and security events, append-only | auditor role, admins |

1. Every row in `tenant_data` carries a non-null `tenant_id`. There is no
   "system" tenant with wider rights than a normal one.
2. Isolation is enforced twice: in the service layer (every query is built with
   the tenant from the authenticated identity) and by PostgreSQL row level
   security (`USING (tenant_id = current_setting('app.tenant_id')::uuid)`).
3. Database roles are distinct: `mb_public_read`, `mb_incident_write`,
   `mb_analyst`, `mb_curator`, `mb_migrate`. No role is a superuser, and the API
   connects with the least-privileged role it needs for the current request.
4. Raw incident rows live only in `tenant_data`. The public feed's role has no
   `SELECT` on that schema at all — not even a filtered one.

## Consequences

- Every integration test must attempt a cross-tenant read and expect failure at
  both layers.
- A missing `app.tenant_id` setting must fail closed: the RLS policy returns no
  rows rather than all rows.
- Operational cost: one database instead of one per customer; the isolation
  burden moves into policies and tests.
- Tenant deletion is a data lifecycle problem (ADR-0007), not a `DROP SCHEMA`.

## Verification

`tests/integration/tenant_isolation.rs`: cross-tenant read/write rejected; empty
`app.tenant_id` returns nothing; public-feed role denied on `tenant_data`.
