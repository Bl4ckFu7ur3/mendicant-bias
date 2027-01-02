#!/usr/bin/env bash
# End-to-End: a real Linux client enrolling against a running backend.
#
# Everything here is real - a TLS server, a client certificate, the agent binary, curl.
# Nothing is mocked. What it covers, in order:
#
#   1. operator issues an invitation (admin certificate)
#   2. client generates its key locally
#   3. enrollment: claim with the public key
#   4. sign the challenge, complete
#   5. mutual TLS to the API
#   6. GET /v1/devices/me succeeds
#   7. consent granted explicitly
#   8. consent withdrawn
#   9. with consent withdrawn, telemetry is refused
#  10. device revoked, the next call is refused
#
# Requirements: openssl, curl, psql, a running PostgreSQL, the release binaries built.
# Credentials come from PGUSER/PGPASSWORD: locally trust auth usually makes the password
# unnecessary, in CI it is not - the first CI run failed with 'invalid connection string' because
# the DSN had no password at all.
# Nothing production: throwaway CA, throwaway certificates, a temporary database, all in a
# scratch directory that is removed afterwards.
#
#   ./tests/e2e/client_backend.sh
#
# CI does not run this (it needs a live server on a port); it is the manual end-to-end
# proof, and it prints every step with its result so a failure says which step broke.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SERVICE="$ROOT/services/intelligence-api"
SERVER_BIN="$SERVICE/target/release/serve"
CLIENT_BIN="$ROOT/target/release/mendicant-agent"

PGHOST=${PGHOST:-/tmp}
PGPORT=${PGPORT:-55432}
PGUSER=${PGUSER:-postgres}
DB_NAME="mb_e2e_$$"
WORK="$(mktemp -d)"
SERVER_PID=""

step()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()    { printf '   \033[32mOK\033[0m   %s\n' "$*"; }
fail()  { printf '   \033[31mFAIL\033[0m %s\n' "$*" >&2; cleanup; exit 1; }

cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    dropdb --if-exists -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" "$DB_NAME" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fingerprint() {
    openssl x509 -in "$1" -outform DER | sha256sum | cut -d' ' -f1
}

# ------------------------------------------------------------------ prerequisites
step "Prerequisites"
for binary in "$SERVER_BIN" "$CLIENT_BIN"; do
    [[ -x "$binary" ]] || fail "missing binary: $binary (run: make build-release / cargo build --release)"
done
command -v openssl >/dev/null || fail "openssl not found"
command -v curl >/dev/null || fail "curl not found"
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -c 'SELECT 1' >/dev/null 2>&1 \
    || fail "no PostgreSQL at $PGHOST:$PGPORT"
ok "binaries and database available"

# ------------------------------------------------------------------ certificates
step "Certificates (throwaway)"
CA_KEY="$WORK/ca.key"; CA_PEM="$WORK/ca.pem"
openssl req -x509 -newkey rsa:2048 -keyout "$CA_KEY" -out "$CA_PEM" -days 2 -nodes \
    -subj "/CN=mb-e2e-ca" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1' > "$WORK/san.ext"

issue() { # name, cn
    openssl req -newkey rsa:2048 -keyout "$WORK/$1.key" -out "$WORK/$1.csr" -nodes \
        -subj "/CN=$2" 2>/dev/null
    openssl x509 -req -in "$WORK/$1.csr" -CA "$CA_PEM" -CAkey "$CA_KEY" -CAcreateserial \
        -out "$WORK/$1.pem" -days 2 -extfile "$WORK/san.ext" 2>/dev/null
}
issue server "localhost"
issue device "mb-e2e-device"
issue admin  "mb-e2e-admin"
ok "CA, server, device and admin certificate issued"

# ------------------------------------------------------------------ database
step "Database"
createdb -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" "$DB_NAME"
MB_DATABASE_URL="host=$PGHOST port=$PGPORT user=$PGUSER dbname=$DB_NAME${PGPASSWORD:+ password=$PGPASSWORD}" \
    "$SERVICE/target/release/migrate" "$ROOT/migrations" >/dev/null
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -q -v ON_ERROR_STOP=1 \
    -f "$ROOT/tests/setup_probe_role.sql" >/dev/null 2>&1 || true
TENANT=$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -tAc \
    "INSERT INTO tenant_data.tenant (id, name) VALUES (gen_random_uuid(), 'e2e') RETURNING id" | head -1)
ADMIN_FP=$(fingerprint "$WORK/admin.pem")
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -q -c \
    "INSERT INTO tenant_data.admin_certificate (fingerprint, tenant_id, role, label)
     VALUES ('$ADMIN_FP', '$TENANT', 'curator', 'e2e-admin')"
ok "database $DB_NAME migrated, tenant and admin certificate registered"

# ------------------------------------------------------------------ server
step "Server start"
MB_DATABASE_URL="host=$PGHOST port=$PGPORT user=$PGUSER dbname=$DB_NAME${PGPASSWORD:+ password=$PGPASSWORD}" \
MB_TLS_CERT="$WORK/server.pem" MB_TLS_KEY="$WORK/server.key" MB_CA_BUNDLE="$CA_PEM" \
MB_BIND=127.0.0.1:18443 MB_MANAGEMENT_BIND=127.0.0.1:18082 \
    "$SERVER_BIN" > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
    curl -s --max-time 1 http://127.0.0.1:18082/healthz >/dev/null 2>&1 && break
    sleep 0.25
done
curl -s --max-time 2 http://127.0.0.1:18082/healthz >/dev/null 2>&1 \
    || { cat "$WORK/server.log" >&2; fail "server did not become healthy"; }
ok "server healthy on 18443 (mTLS) / 18082 (management)"

API=https://127.0.0.1:18443
ADMIN=(--cert "$WORK/admin.pem" --key "$WORK/admin.key" --cacert "$CA_PEM")
DEVICE=(--cert "$WORK/device.pem" --key "$WORK/device.key" --cacert "$CA_PEM")

# ------------------------------------------------------------------ 1. invitation
step "1. Operator issues an invitation"
INVITATION=$(curl -sS "${ADMIN[@]}" -X POST "$API/v1/device-enrollments" \
    -H 'content-type: application/json' -d '{"label":"e2e-device"}')
SECRET=$(printf '%s' "$INVITATION" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])' 2>/dev/null) \
    || fail "no secret in response: $INVITATION"
[[ -n "$SECRET" ]] || fail "empty secret"
ok "invitation issued (secret ${#SECRET} chars)"

# ------------------------------------------------------------------ 2. client key
step "2. Client generates its key locally"
export XDG_CONFIG_HOME="$WORK/client"
"$CLIENT_BIN" enroll init >/dev/null || fail "enroll init failed"
KEY_FILE="$XDG_CONFIG_HOME/mendicant-bias/identity.key"
[[ -f "$KEY_FILE" ]] || fail "no identity.key written"
PERMS=$(stat -c '%a' "$KEY_FILE")
[[ "$PERMS" == "600" ]] || fail "identity.key has mode $PERMS, expected 600"
"$CLIENT_BIN" enroll init >/dev/null 2>&1 && fail "a second init must be refused"
ok "identity created, mode 600, second init refused"

# ------------------------------------------------------------------ 3+4. enrollment
step "3+4. Claim, sign the challenge, complete"
"$CLIENT_BIN" enroll claim --secret "$SECRET" --server "$API" \
    --ca "$CA_PEM" --cert "$WORK/device.pem" --key "$WORK/device.key" | sed 's/^/   /'
STATE=$("$CLIENT_BIN" enroll status | awk '/^state:/ {print $2}')
[[ "$STATE" == "challenge_pending" ]] || fail "expected challenge_pending, got $STATE"
ok "claimed, challenge stored"

"$CLIENT_BIN" enroll complete --secret "$SECRET" --server "$API" \
    --ca "$CA_PEM" --cert "$WORK/device.pem" --key "$WORK/device.key" | sed 's/^/   /'
STATE=$("$CLIENT_BIN" enroll status | awk '/^state:/ {print $2}')
[[ "$STATE" == "consent_required" ]] || fail "expected consent_required after enrollment, got $STATE"
ok "enrolled; state is consent_required - no transmission before consent"

# ------------------------------------------------------------------ 5+6. mTLS + /me
step "5+6. Mutual TLS and GET /v1/devices/me"
ME=$(curl -sS -w '\n%{http_code}' "${DEVICE[@]}" "$API/v1/devices/me")
CODE=$(printf '%s' "$ME" | tail -1)
BODY=$(printf '%s' "$ME" | sed '$d')
[[ "$CODE" == "200" ]] || fail "/v1/devices/me returned $CODE: $BODY"
DEVICE_ID=$(printf '%s' "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["device_id"])')
ok "/v1/devices/me returned 200 for device $DEVICE_ID"

step "5b. The same call without a client certificate is refused"
curl -s --max-time 3 --cacert "$CA_PEM" -o /dev/null "$API/v1/devices/me" \
    && fail "the API answered without a client certificate"
ok "no certificate, no answer"

step "7. Consent granted explicitly"
# A consent version needs published text before a device may agree to it, and `set_consent` needs
# a tenant context to see the device at all. Both are enforced by the database now; the test goes
# through them instead of around them, which is what an operator does.
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -q -c \
    "INSERT INTO tenant_data.consent_document (category, version, text_digest, published_at, source)
     VALUES ('security_event', 1, 'e2e0000000000000000000000000000000000000000000000000000000000000', now(), 'e2e')
     ON CONFLICT DO NOTHING" >/dev/null 2>&1 \
    || fail "could not publish the consent document"
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -q -c \
    "SELECT tenant_data.set_consent('$TENANT', '$DEVICE_ID', 'security_event', true, 1, 'admin:e2e')" \
    >/dev/null 2>&1 || fail "set_consent(version 1) failed although the consent document is published"
CONSENT=$(curl -sS -w '\n%{http_code}' "${DEVICE[@]}" "$API/v1/devices/me/consents")
CODE=$(printf '%s' "$CONSENT" | tail -1)
[[ "$CODE" == "200" ]] || fail "consent read returned $CODE"
printf '%s\n' "$CONSENT" | sed '$d' | grep -q '"enabled": *true' || fail "consent not enabled: $CONSENT"
ok "consent active and visible to the device"

# ------------------------------------------------------------------ 8. withdrawal
step "8. Consent withdrawn"
# No new consent text, no superuser: a withdrawal ends an agreement, it does not start a new
# one. The previous version of this test published v2 with psql as postgres first - which
# hid the fact that withdrawal was impossible through the product (review finding H-2).
psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -q -c \
    "SELECT tenant_data.set_consent('$TENANT', '$DEVICE_ID', 'security_event', false, 1, 'admin:e2e')" \
    >/dev/null 2>&1 || fail "withdrawal with the current version failed - H-2 is back"
ok "consent withdrawn without a new consent text"

# ------------------------------------------------------------------ 9. no telemetry
step "9. After withdrawal no telemetry is accepted"
# The exact shape of IncidentSubmission: deny_unknown_fields, so a wrong field name is a
# 400 and not a consent decision. The first version of this test got 400 here.
INCIDENT='{"schema_version":"1.0","consent_version":2,"category":"security_event",
  "summary":"e2e consent withdrawal check","client_event_id":"e2e-consent-withdrawal-0001",
  "occurred_at":"2026-01-01T12:00:00Z","indicators":{"hashes":[],"packages":[],"ports":[]}}'
RESP=$(curl -sS -w '\n%{http_code}' "${DEVICE[@]}" -X POST "$API/v1/incidents" \
    -H 'content-type: application/json' -d "$INCIDENT")
CODE=$(printf '%s' "$RESP" | tail -1)
[[ "$CODE" == "403" ]] || fail "expected 403 after consent withdrawal, got $CODE: $RESP"
ok "telemetry refused with 403"

# ------------------------------------------------------------------ 10. revocation
step "10. Device revoked, the next call is refused"
REVOKE=$(curl -sS -w '\n%{http_code}' "${ADMIN[@]}" -X POST \
    -H 'content-type: application/json' -d '{"reason":"e2e test teardown"}' \
    "$API/v1/admin/devices/$DEVICE_ID/revoke")
REVOKE_CODE=$(printf '%s' "$REVOKE" | tail -1)
# Without -f, curl exits 0 even on 4xx - the first version of this test ignored a failed
# revocation and then blamed the API for still answering.
[[ "$REVOKE_CODE" == "200" || "$REVOKE_CODE" == "204" ]] \
    || fail "revocation returned $REVOKE_CODE: $(printf '%s' "$REVOKE" | sed '$d')"
DB_STATUS=$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -tAc \
    "SELECT status FROM tenant_data.device WHERE id = '$DEVICE_ID'")
[[ "$DB_STATUS" == "revoked" ]] || fail "device status is $DB_STATUS, expected revoked"
ok "device revoked in the database"

RESP=$(curl -sS -w '\n%{http_code}' "${DEVICE[@]}" "$API/v1/devices/me")
CODE=$(printf '%s' "$RESP" | tail -1)
[[ "$CODE" == "403" || "$CODE" == "401" ]] || fail "expected 401/403 after revocation, got $CODE"
ok "revoked device refused with $CODE"

printf '\n\033[32m== All ten steps passed ==\033[0m\n'
