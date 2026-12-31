#!/usr/bin/env bash
# Checks for the service crate, which is deliberately not a workspace member.
#
# Why this script exists: `make check` covers the workspace, and the service is not part
# of it - so "make check passed" said nothing about the intelligence API. Worse, the
# service tests skip themselves when the database variables are missing and *count as
# passed*, so a green run could mean "nothing was tested".
#
# This script therefore refuses to run rather than pretending:
#   * it needs a database and says how to get one,
#   * it verifies the database is reachable before running anything,
#   * it fails when the RLS tests did not actually execute.
#
# Environment:
#   MB_OWNER_DATABASE_URL  role that may migrate and seed fixtures (required)
#   MB_API_DATABASE_URL    least-privilege role the service runs as (required)
#   MB_SERVICE_TEST_DB     optional database name to create and drop (needs MB_ADMIN_URL)
#   MB_ADMIN_URL           admin connection used to create MB_SERVICE_TEST_DB
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE="$ROOT/services/intelligence-api"

fail() {
  printf '\n%s\n' "FAILED: $*" >&2
  exit 1
}

if [[ -z "${MB_OWNER_DATABASE_URL:-}" || -z "${MB_API_DATABASE_URL:-}" ]]; then
  cat >&2 <<'MESSAGE'
FAILED: the service checks need a database, and none is configured.

  export MB_OWNER_DATABASE_URL="host=/tmp port=55432 user=postgres dbname=mb_check"
  export MB_API_DATABASE_URL="host=/tmp port=55432 user=mb_api password=... dbname=mb_check"

Without these the integration tests skip themselves and report success - which is exactly
the trap this script exists to close. A local instance, if you do not have one:

  ~/.pg0/installation/18.7.0/bin/initdb -D /tmp/mbdb -U postgres --auth=trust
  ~/.pg0/installation/18.7.0/bin/pg_ctl -D /tmp/mbdb -o "-p 55432 -k /tmp -c listen_addresses=''" start
  createdb -h /tmp -p 55432 -U postgres mb_check
MESSAGE
  exit 1
fi

command -v cargo >/dev/null 2>&1 || fail "cargo is not on PATH"

printf '%s\n' '==> Check service formatting'
# The service has its own rustfmt run; `cargo fmt --all` at the root never reaches it.
(cd "$SERVICE" && cargo fmt --all -- --check)

printf '%s\n' '==> Apply migrations'
(cd "$SERVICE" && MB_DATABASE_URL="$MB_OWNER_DATABASE_URL" \
  cargo run --quiet --bin migrate -- ../../migrations)

printf '%s\n' '==> Probe roles'
# The RLS tests need mb_api to exist; migration 0011 creates it, this creates the probe role
# the SQL fixtures use.
if command -v psql >/dev/null 2>&1; then
  psql "$MB_OWNER_DATABASE_URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/tests/setup_probe_role.sql" \
    || fail "could not set up the probe role"
else
  printf '%s\n' 'warning: psql not found; skipping the probe-role setup (some SQL probes will fail)' >&2
fi

printf '%s\n' '==> Run SQL probes (before the tests, on a still-empty database)'
# The probes assert exact counts ("tenant A sees exactly one device"), so they need a
# database with no rows from earlier runs. CI starts from an empty service every time; a
# developer's database usually does not. Saying so is honest; skipping silently is the
# failure mode this whole script exists to prevent.
if command -v psql >/dev/null 2>&1; then
  existing=$(psql "$MB_OWNER_DATABASE_URL" -tAc \
    "SELECT count(*) FROM tenant_data.device" 2>/dev/null || echo "0")
  if [[ "${existing:-0}" -gt 0 ]]; then
    cat >&2 <<MESSAGE

FAILED: the SQL probes need a database without rows, and this one holds $existing device(s).

  The probes assert exact counts. Earlier test runs leave data behind, so they report
  "tenant A sees N devices, expected 1" - which looks like a security regression but is
  only a dirty fixture.

  Use a fresh database:
    dropdb ... && createdb ...
    make check-service

MESSAGE
    exit 1
  fi

  for probe in isolation_probe slice_c_probe resolver_privileges_probe; do
    if [[ -f "$ROOT/tests/$probe.sql" ]]; then
      psql "$MB_OWNER_DATABASE_URL" -q -v ON_ERROR_STOP=1 -f "$ROOT/tests/$probe.sql" \
        || fail "probe $probe failed"
      printf '    %s: passed\n' "$probe"
    fi
  done
else
  printf '%s\n' 'warning: psql not found; SQL probes were not run' >&2
fi

printf '%s\n' '==> Run service tests'
set +e
(cd "$SERVICE" && cargo test 2>&1 | tee /tmp/mb-service-tests.log)
status=${PIPESTATUS[0]}
set -e
[[ $status -eq 0 ]] || fail "service tests failed (see /tmp/mb-service-tests.log)"

# Silence is the failure mode this script guards against: if the RLS test did not run,
# the database variables did not reach it.
if grep -q 'skipped: database not configured' /tmp/mb-service-tests.log; then
  fail "some tests skipped because the database was not reachable from the test process"
fi
if ! grep -q 'the_api_role_can_write_what_the_service_writes' /tmp/mb-service-tests.log; then
  fail "the RLS proof did not run - the least-privilege role was never exercised"
fi

printf '%s\n' '==> Check service clippy'
(cd "$SERVICE" && cargo clippy --all-targets -- -D warnings)

printf '%s\n' '==> All service checks passed'
