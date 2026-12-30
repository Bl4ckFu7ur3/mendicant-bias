#!/usr/bin/env bash
# Prove the legacy-quarantine path end to end on a database that really carries a
# cross-tenant incident row.
#
# The review's point was that a successful migration is not proof that the
# composite FK is validated: 0003 catches the foreign_key_violation and leaves the
# constraint NOT VALID. This script builds exactly that situation and asserts what
# 0004 does with it.
#
#   tests/legacy_quarantine_probe.sh "host=/tmp port=55432 user=postgres dbname=probe"
set -euo pipefail

URL="${1:?usage: $0 <database-url>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

psql_q() { psql "$URL" -tAc "$1"; }

echo "--- building a pre-0002 database with a cross-tenant row"
psql "$URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/migrations/0001_initial.sql"

psql "$URL" -q -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO tenant_data.tenant (id, name) VALUES
    ('11111111-1111-1111-1111-111111111111', 'tenant-a'),
    ('22222222-2222-2222-2222-222222222222', 'tenant-b');
INSERT INTO tenant_data.device (id, tenant_id, public_key_fingerprint, client_version) VALUES
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 'fp-b', '0.1.0');
-- tenant A pointing at tenant B's device: legal before the composite FK exists
INSERT INTO tenant_data.incident_report
    (id, tenant_id, device_id, category, schema_version, event_window_from,
     event_window_to, indicators, source_confidence, client_rule, consent, status, dedup_hash)
VALUES
    ('cccccccc-cccc-cccc-cccc-cccccccccccc', '11111111-1111-1111-1111-111111111111',
     'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'security_event', '0.1.0', now(), now(),
     '{}', 0.5, '{}', '{}', 'quarantined', 'cross-tenant-row');
SQL

test "$(psql_q 'SELECT count(*) FROM tenant_data.incident_report')" = "1" \
    || { echo "FAIL: fixture not created"; exit 1; }

echo "--- 0002 and 0003 (0003 must leave the FK unvalidated and warn)"
psql "$URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/migrations/0002_slice_c.sql"
# capture instead of piping into grep -q: an early-exiting grep sends SIGPIPE and
# would kill psql mid-migration
out0003="$(psql "$URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/migrations/0003_legacy_repair.sql" 2>&1 || true)"
case "$out0003" in
    *"left NOT VALID"*) echo "    0003 warned as expected: constraint left unvalidated" ;;
    *) echo "    note: 0003 produced no warning (check the fixture)" ;;
esac

before="$(psql_q "SELECT convalidated FROM pg_constraint WHERE conname = 'incident_device_tenant_fk'")"
echo "    convalidated after 0003: $before"
if [ "$before" = "t" ]; then
    echo "FAIL: expected the FK to remain unvalidated while a cross-tenant row exists"
    exit 1
fi

echo "--- 0004 must quarantine the row, preserve it and validate the constraint"
out0004="$(psql "$URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/migrations/0004_slice_c_followups.sql" 2>&1 || true)"
case "$out0004" in
    *quarantined*) echo "    0004 quarantined the offending row" ;;
    *) echo "FAIL: 0004 did not report a quarantine"; exit 1 ;;
esac

after="$(psql_q "SELECT convalidated FROM pg_constraint WHERE conname = 'incident_device_tenant_fk'")"
live="$(psql_q 'SELECT count(*) FROM tenant_data.incident_report')"
quarantined="$(psql_q 'SELECT count(*) FROM tenant_data.incident_quarantine')"
payload="$(psql_q "SELECT payload->>'dedup_hash' FROM tenant_data.incident_quarantine LIMIT 1")"

echo "    convalidated after 0004: $after"
echo "    live rows: $live | quarantined: $quarantined | payload dedup_hash: $payload"

test "$after" = "t" || { echo "FAIL: FK still not validated"; exit 1; }
test "$live" = "0" || { echo "FAIL: cross-tenant row still live"; exit 1; }
test "$quarantined" = "1" || { echo "FAIL: row was not quarantined"; exit 1; }
test "$payload" = "cross-tenant-row" || { echo "FAIL: payload not preserved"; exit 1; }

echo "--- legacy quarantine probe passed"
