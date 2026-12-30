# Phase 3 backend foundation

**Status:** MVP slice 1–2 (data model, migrations, tenant isolation, workflow
rules). No HTTP endpoint, no signing, no distribution, no billing.

Crate: `services/intelligence-api` (own package, not a workspace member, so the
endpoint agent keeps its dependency set and build time).

## What exists

| Component | File | Purpose |
|---|---|---|
| Migration | `migrations/0001_initial.sql` | three schemas, roles, tables, RLS policies, grants |
| Migrator | `src/bin/migrate.rs` | applies `*.sql` once, tracked in `public.schema_migrations` |
| Pool + tenant access | `src/db.rs` | typed tenant-scoped queries, context set per transaction |
| Model | `src/model.rs` | Device, IncidentReport, ResearchCase, IntelligenceRecord, ApprovalEvent, AuditEvent |
| Workflow | `src/workflow.rs` | state machine and two-person approval rule |

## Data separation (ADR-0006)

| Schema | Content | Role |
|---|---|---|
| `public_intel` | reviewed intelligence only, **no** `tenant_id`/`device_id` column | `mb_public_read` |
| `tenant_data` | tenants, devices, incident reports, research cases | `mb_incident_write`, `mb_analyst` |
| `audit` | approval and audit events, append-only (UPDATE/DELETE revoked) | `mb_analyst`, `mb_curator` |

RLS is the second layer: every policy uses
`NULLIF(current_setting('app.tenant_id', true), '')::uuid`, so an unset or empty
context yields **no rows**, never all rows. Write policies carry `WITH CHECK`, so
a tenant cannot insert a row for another tenant — without it, PostgreSQL refuses
the insert outright (which is the safe failure, but the policy is the intent).

## Proof, not intention

`services/intelligence-api/tests/tenant_isolation.rs` connects as the
**non-superuser** role `mb_probe`, because a superuser bypasses RLS and would make
every assertion meaningless. Four tests: tenant sees only its own devices, an
unrelated tenant context sees zero rows, `public_intel` has no tenant/device
columns, migrations are idempotent.

`tests/isolation_probe.sql` does the same at SQL level and adds a cross-tenant
insert attempt.

## Workflow rules

`received → quarantined → triaged → researching → validation_pending →
curator_review → approved | rejected`, with `needs_more_evidence` as an explicit
way back. `transition()` refuses approval by `analyst` or `ai_worker` (ADR-0008).
`decide()` counts **distinct** human approvers: stable needs two, preview and
candidate need one, and one curator approving twice changes nothing.

## Local run

```bash
# a database of your own; the embedded PostgreSQL from pg0 works
initdb -D /tmp/mbdb && pg_ctl -D /tmp/mbdb -o "-p 55432 -k /tmp" start
createdb -h /tmp -p 55432 mandb_test

cd services/intelligence-api
MB_DATABASE_URL="host=/tmp port=55432 user=$USER dbname=mandb_test" cargo run --bin migrate
psql -h /tmp -p 55432 -d mandb_test -f ../../tests/setup_probe_role.sql
MB_TEST_DATABASE_URL=… MB_OWNER_DATABASE_URL=… cargo test
```

## Not implemented

No HTTP layer (PR D), no intake endpoint (PR C), no signing, no distribution, no
billing, no purge scheduler. The approval policy exists as rules and tests, not as
an endpoint.
