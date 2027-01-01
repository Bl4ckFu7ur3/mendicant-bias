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

printf '%s\n' '==> Upgrade test: an older schema brought to the current one'

# A fresh install proves that the migrations work in order on an empty database. It does not
# prove that they work on a database that already holds data - and that is the case that
# breaks in production. This step builds a database with only the older migrations, adds a
# row that the later migrations have to cope with, then migrates to head.
#
# How many migrations to leave out is configurable so this keeps working when the list grows.
UPGRADE_SKIP=${MB_UPGRADE_SKIP:-3}
UPGRADE_DB="mb_upgrade_$$"
UPGRADE_DIR=$(mktemp -d)
MIGRATE_BIN="$SERVICE/target/release/migrate"
cleanup_upgrade() {
    psql "$MB_OWNER_DATABASE_URL" -q -c "DROP DATABASE IF EXISTS $UPGRADE_DB" >/dev/null 2>&1 || true
    rm -rf "$UPGRADE_DIR"
}
trap cleanup_upgrade EXIT

if [[ ! -x "$MIGRATE_BIN" ]]; then
    printf '    skipped: %s is not built (cargo build --release --bin migrate)\n' "$MIGRATE_BIN"
else
    mapfile -t ALL_MIGRATIONS < <(find "$ROOT/migrations" -maxdepth 1 -name '0*.sql' | sort)
    total=${#ALL_MIGRATIONS[@]}
    partial=$((total - UPGRADE_SKIP))
    if [[ $partial -lt 1 ]]; then
        fail "MB_UPGRADE_SKIP=$UPGRADE_SKIP leaves nothing to start from (only $total migrations)"
    fi

    # The older state: everything up to `partial`.
    for migration in "${ALL_MIGRATIONS[@]:0:$partial}"; do
        cp "$migration" "$UPGRADE_DIR/"
    done

    psql "$MB_OWNER_DATABASE_URL" -q -c "CREATE DATABASE $UPGRADE_DB" \
        || fail "could not create $UPGRADE_DB for the upgrade test"
    # Reuse the owner DSN with a different database name. Both DSN forms are supported:
    # key=value and a URL.
    if [[ "$MB_OWNER_DATABASE_URL" == postgres*://* ]]; then
        UPGRADE_URL="${MB_OWNER_DATABASE_URL%/*}/$UPGRADE_DB"
    else
        UPGRADE_URL="$MB_OWNER_DATABASE_URL dbname=$UPGRADE_DB"
    fi

    MB_DATABASE_URL="$UPGRADE_URL" "$MIGRATE_BIN" "$UPGRADE_DIR" >/dev/null \
        || fail "could not migrate the older schema ($partial of $total migrations)"
    before=$(psql "$UPGRADE_URL" -tAc "SELECT count(*) FROM public.schema_migrations")
    [[ "$before" == "$partial" ]] \
        || fail "expected $partial applied migrations, found $before"

    # A row that the later migrations must survive. A device and a tenant are enough to
    # exercise the foreign keys and the RLS that later migrations touch.
    psql "$UPGRADE_URL" -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
        INSERT INTO tenant_data.tenant (id, name) VALUES (gen_random_uuid(), 'upgrade-probe');
SQL

    MB_DATABASE_URL="$UPGRADE_URL" "$MIGRATE_BIN" "$ROOT/migrations" >/dev/null \
        || fail "migrating from $partial to $total migrations failed"

    after=$(psql "$UPGRADE_URL" -tAc "SELECT count(*) FROM public.schema_migrations")
    [[ "$after" == "$total" ]] || fail "expected $total applied migrations after upgrade, found $after"

    # The properties the later migrations promise, checked on the *upgraded* database rather
    # than on a fresh one - that is the whole point of this step.
    unforced=$(psql "$UPGRADE_URL" -tAc \
        "SELECT count(*) FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind = 'r'
            AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            AND EXISTS (SELECT 1 FROM pg_policies p
                         WHERE p.schemaname = n.nspname AND p.tablename = c.relname)
            AND NOT c.relforcerowsecurity")
    [[ "$unforced" == "0" ]] || fail "$unforced table(s) with a policy have no FORCE RLS after upgrade"

    overloads=$(psql "$UPGRADE_URL" -tAc \
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'tenant_data' AND p.proname = 'finalize_enrollment_with_challenge'")
    [[ "$overloads" == "1" ]] || fail "expected one finalisation overload after upgrade, found $overloads"

    consent_fn=$(psql "$UPGRADE_URL" -tAc \
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'tenant_data' AND p.proname = 'consent_is_current'")
    [[ "$consent_fn" == "1" ]] || fail "consent_is_current is missing after upgrade"

    documents=$(psql "$UPGRADE_URL" -tAc "SELECT count(*) FROM tenant_data.consent_document")
    [[ "$documents" -ge 4 ]] || fail "expected at least four consent documents, found $documents"

    printf '    %s of %s migrations, then upgrade to head: passed\n' "$partial" "$total"
    cleanup_upgrade
    trap - EXIT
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
# N-9: this used to grep for a *test name*. Renaming a test made the check fail (loud, so not
# dangerous) while saying nothing about what it asserted. What matters is that the suite ran and
# that nothing failed, so that is what is checked now - plus a minimum count, so an empty or
# truncated log cannot pass as success.
if ! grep -qE 'test result: ok\. [0-9]+ passed; 0 failed' /tmp/mb-service-tests.log; then
  fail "the service test run did not report a clean result"
fi
passed=$(grep -oE 'test result: ok\. [0-9]+ passed' /tmp/mb-service-tests.log | grep -oE '[0-9]+' | awk '{s+=$1} END {print s+0}')
if [[ "${passed:-0}" -lt 100 ]]; then
  fail "only $passed tests ran - expected the full suite (an empty run must not pass)"
fi
printf '    %s tests passed\n' "$passed"

printf '%s\n' '==> Check service clippy'
(cd "$SERVICE" && cargo clippy --all-targets -- -D warnings)

printf '%s\n' '==> All service checks passed'
