#!/usr/bin/env bash
# Cross-distribution validation for the read-only agent.
#
# What this does NOT do: it does not run a full Debian/Ubuntu installation and it
# does not touch any host. It downloads the official package index of a release,
# builds a dpkg status database with real package names/versions/architectures,
# and runs the release binary inside a bubblewrap namespace against a **real**
# dpkg-query binary.
#
# What this proves: the agent's dpkg path works against real distribution
# metadata and a real dpkg-query, including large package sets, truncation,
# unreadable status databases and a second distribution.
#
# What this cannot prove: behaviour of a fully installed system (triggers, file
# lists, maintainer scripts) and LSM behaviour (AppArmor/SELinux policies are
# not active in this sandbox).
#
# Usage:
#   tests/cross-distro/run.sh --fetch          # one-time download of the indexes and dpkg
#   tests/cross-distro/run.sh                  # run the cases with prepared data
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${CROSS_DISTRO_WORK:-${TMPDIR:-/tmp}/mendicant-cross-distro}"
RPM_ROOT="$WORK/rocky-rw"
PY="${PYTHON:-python3}"
BIN="$ROOT/target/release/mendicant-agent"
SCHEMA="$ROOT/schemas/host-inventory.schema.json"
MUSL_BIN="$ROOT/target/x86_64-unknown-linux-musl/release/mendicant-agent"

DEB_INDEX_URL="https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"
UBU_INDEX_URL="http://archive.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages.xz"

pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
no()  { echo "FAIL  $*"; fail=$((fail+1)); }

fetch() {
  mkdir -p "$WORK/data"
  if [ ! -f "$WORK/data/Packages.xz" ]; then
    echo "downloading Debian 12 index"
    curl -sSL --max-time 300 -o "$WORK/data/Packages.xz" "$DEB_INDEX_URL"
  fi
  if [ ! -f "$WORK/data/Packages-ubuntu.xz" ]; then
    echo "downloading Ubuntu 24.04 index"
    curl -sSL --max-time 300 -o "$WORK/data/Packages-ubuntu.xz" "$UBU_INDEX_URL"
  fi
  if [ ! -x "$WORK/dpkg-root/usr/bin/dpkg-query" ]; then
    echo "downloading the dpkg package"
    url=$(pacman -Sp dpkg 2>/dev/null | tail -1)
    [ -n "$url" ] || { echo "cannot resolve the dpkg package URL"; return 1; }
    curl -sSL --max-time 300 -o "$WORK/data/dpkg.pkg.tar.zst" "$url"
    mkdir -p "$WORK/dpkg-root"
    bsdtar -xf "$WORK/data/dpkg.pkg.tar.zst" -C "$WORK/dpkg-root"
    mkdir -p "$WORK/dpkg-bin"
    cp "$WORK/dpkg-root/usr/bin/dpkg-query" "$WORK/dpkg-bin/"
  fi
  printf 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\n' > "$WORK/data/os-release-debian"
  printf 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n' > "$WORK/data/os-release-ubuntu"

  "$PY" "$ROOT/tests/cross-distro/build_status.py" --packages "$WORK/data/Packages.xz" \
        --output "$WORK/deb12-real" --installed 1800
  "$PY" "$ROOT/tests/cross-distro/build_status.py" --packages "$WORK/data/Packages.xz" \
        --output "$WORK/deb12-full"
  "$PY" "$ROOT/tests/cross-distro/build_status.py" --packages "$WORK/data/Packages-ubuntu.xz" \
        --output "$WORK/ubuntu" --installed 1200
}

# run_agent <statusdir> <osrelease> <out> [args...]
run_agent() {
  local status="$1" osrel="$2" out="$3"
  shift 3
  # /usr/bin is replaced by a directory holding only the real dpkg-query:
  # bubblewrap cannot create a file at a path that does not exist on the host.
  bwrap --bind / / \
        --tmpfs /usr/bin \
        --ro-bind "$WORK/dpkg-bin" /usr/bin \
        --tmpfs /var/lib \
        --dir /var/lib/dpkg \
        --ro-bind "$status" /var/lib/dpkg \
        --ro-bind "$osrel" /etc/os-release \
        --dev-bind /dev /dev --proc /proc --unshare-net \
        "$BIN" "$@" > "$out" 2>"$out.err"
}

assert() {
  local name="$1" out="$2" expr="$3"
  if [ ! -s "$out" ]; then no "$name (no output)"; return; fi
  if "$PY" -c '
import json,sys
d=json.load(open(sys.argv[1])); pi=d.get("package_inventory",{}); os_=d
sys.exit(0 if eval(sys.argv[2], {"d":d,"pi":pi}) else 1)' "$out" "$expr"; then
    ok "$name"
  else
    no "$name"; echo "      expected: $expr"
    "$PY" -c 'import json,sys;d=json.load(open(sys.argv[1]));print("      got:", json.dumps(d.get("package_inventory",{}))[:300])' "$out"
  fi
}

schema_ok() {
  if "$PY" - "$SCHEMA" "$2" <<'PYEOF'
import json,sys
from jsonschema import Draft202012Validator
schema=json.load(open(sys.argv[1])); inst=json.load(open(sys.argv[2]))
sys.exit(0 if not list(Draft202012Validator(schema).iter_errors(inst)) else 1)
PYEOF
  then ok "schema valid: $1"; else no "schema invalid: $1"; fi
}


# ---------------------------------------------------------------- RPM (Rocky 9)
# A real rpm binary against a real rpm database. The agent must be statically
# linked because the Rocky root filesystem ships glibc 2.34 while the host has a
# newer one; a static binary runs unchanged in both.
prepare_rpm() {
  "$PY" "$ROOT/tests/cross-distro/prepare_rpm.py" --work "$WORK" || return 1
  rm -rf "$RPM_ROOT"
  cp -a "$WORK/rocky/root" "$RPM_ROOT"
  for link in bin lib lib64 sbin; do
    case "$link" in
      bin) target=usr/bin;; lib) target=usr/lib;; lib64) target=usr/lib64;; sbin) target=usr/sbin;;
    esac
    [ -e "$RPM_ROOT/$link" ] || ln -s "$target" "$RPM_ROOT/$link"
  done
  if [ ! -x "$MUSL_BIN" ]; then
    echo "note: no static agent binary; build with"
    echo "      cargo build --release --target x86_64-unknown-linux-musl"
    return 1
  fi
  bwrap --bind "$RPM_ROOT" / --ro-bind "$WORK/rocky/rpms" /rpms         --proc /proc --dev /dev --unshare-net         /usr/bin/bash -c 'rpm -i --justdb --nodeps --nosignature --nodigest /rpms/*.rpm' \
        >"$WORK/rpmdb.log" 2>&1
  return 0
}

run_rpm() {
  local out="$1"; shift
  bwrap --bind "$RPM_ROOT" / --ro-bind "$MUSL_BIN" /usr/bin/mendicant-agent         --proc /proc --dev /dev --unshare-net         /usr/bin/mendicant-agent "$@" > "$out" 2>"$out.err"
}

rpm_cases() {
  echo "### R1 Rocky Linux 9 with a real rpm database"
  run_rpm "$WORK/r1.json"
  assert "rocky: rpm inventory parsed" "$WORK/r1.json" \
    "pi['manager']=='rpm' and pi['count']>30 and pi['truncated'] is False and pi['warning'] is None"
  assert "rocky: os name" "$WORK/r1.json" "d['os_pretty_name']=='Rocky Linux 9.5 (Blue Onyx)'"
  assert "rocky: version-release kept" "$WORK/r1.json" \
    "all('-' in p['version'] for p in pi['packages'] if p['version'])"
  # Regression: the epoch must survive into the inventory. dbus-libs and
  # gdbm-libs in this database carry epoch 1; without it the OSV comparison
  # treats "1.12.20-10.el9" as epoch 0 and misjudges every range.
  assert "rocky: epoch preserved (dbus-libs 1:)" "$WORK/r1.json" \
    "any(p['version'].startswith('1:') for p in pi['packages'])"
  schema_ok "R1" "$WORK/r1.json"

  echo "### R2 Rocky Linux 9 with --max-packages 10"
  run_rpm "$WORK/r2.json" --max-packages 10
  assert "rocky: truncation at 10" "$WORK/r2.json" "pi['count']==10 and pi['truncated'] is True"
  schema_ok "R2" "$WORK/r2.json"
}

main() {
  case "${1:-}" in
    --fetch) fetch || exit 1; echo "prepared in $WORK"; exit 0;;
  esac

  command -v bwrap >/dev/null || { echo "bwrap required"; exit 77; }
  [ -x "$BIN" ] || { echo "build first: cargo build --workspace --release"; exit 1; }
  [ -x "$WORK/dpkg-bin/dpkg-query" ] || { echo "run with --fetch first"; exit 1; }
  [ -d "$WORK/deb12-real" ] || { echo "run with --fetch first"; exit 1; }

  echo "### D1 Debian 12 (bookworm), 1800 installed packages, real dpkg-query"
  run_agent "$WORK/deb12-real" "$WORK/data/os-release-debian" "$WORK/d1.json"
  assert "debian: 1800 installed, no truncation" "$WORK/d1.json" \
    "pi['manager']=='dpkg' and pi['count']==1800 and pi['truncated'] is False and pi['warning'] is None"
  assert "debian: os name from os-release" "$WORK/d1.json" "d['os_pretty_name']=='Debian GNU/Linux 12 (bookworm)'"
  assert "debian: epoch versions preserved" "$WORK/d1.json" "all(p['version'] for p in pi['packages']) and any(':' in p['version'] for p in pi['packages'])"
  schema_ok "D1" "$WORK/d1.json"

  echo "### D2 Debian 12, complete main index (63k packages)"
  t0=$(date +%s)
  run_agent "$WORK/deb12-full" "$WORK/data/os-release-debian" "$WORK/d2.json"
  t1=$(date +%s)
  assert "debian: full index parsed" "$WORK/d2.json" "pi['count']>60000 and pi['truncated'] is False"
  ok "debian: full index took $((t1-t0))s"
  schema_ok "D2" "$WORK/d2.json"

  echo "### D3 Debian 12 with --max-packages 1000"
  run_agent "$WORK/deb12-full" "$WORK/data/os-release-debian" "$WORK/d3.json" --max-packages 1000
  assert "debian: truncation at 1000" "$WORK/d3.json" "pi['count']==1000 and pi['truncated'] is True"
  schema_ok "D3" "$WORK/d3.json"

  echo "### D4 Ubuntu 24.04 LTS (noble), real dpkg-query"
  run_agent "$WORK/ubuntu" "$WORK/data/os-release-ubuntu" "$WORK/d4.json"
  assert "ubuntu: dpkg inventory parsed" "$WORK/d4.json" "pi['manager']=='dpkg' and pi['count']==1200"
  assert "ubuntu: os name" "$WORK/d4.json" "d['os_pretty_name']=='Ubuntu 24.04.1 LTS'"
  schema_ok "D4" "$WORK/d4.json"

  echo "### D5 status database unreadable (permission denied)"
  mkdir -p "$WORK/deb12-denied"
  cp "$WORK/deb12-real/status" "$WORK/deb12-denied/status"
  chmod 000 "$WORK/deb12-denied/status"
  run_agent "$WORK/deb12-denied" "$WORK/data/os-release-debian" "$WORK/d5.json"
  chmod 644 "$WORK/deb12-denied/status"
  assert "denied: reported as a warning, no crash" "$WORK/d5.json" \
    "pi['manager']=='dpkg' and pi['count']==0 and pi['warning'] is not None"
  schema_ok "D5" "$WORK/d5.json"

  echo "### D6 status database missing entirely"
  mkdir -p "$WORK/deb12-empty"
  run_agent "$WORK/deb12-empty" "$WORK/data/os-release-debian" "$WORK/d6.json"
  assert "missing db: warning, empty inventory" "$WORK/d6.json" "pi['count']==0 and pi['warning'] is not None"
  schema_ok "D6" "$WORK/d6.json"

  if [ -d "$WORK/rocky/root" ] && [ -x "$MUSL_BIN" ]; then
    rpm_cases
  else
    echo "SKIP  RPM cases: root filesystem or static binary missing (see --fetch)"
  fi

  echo
  echo "===== PASS=$pass FAIL=$fail ====="
  [ "$fail" -eq 0 ] || exit 1
}

main "$@"
