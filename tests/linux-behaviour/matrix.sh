#!/usr/bin/env bash
# Linux behaviour matrix for the read-only agent.
#
# Each case runs the real release binary inside a bubblewrap namespace whose
# /usr/bin contains a controlled `dpkg-query` / `rpm` stub. The host is never
# modified and the namespace has no network. No third-party system is touched.
#
# Requirements: bash, bubblewrap (bwrap), python3 + jsonschema, and a release
# build (`cargo build --workspace --release`).
#
# Usage: tests/linux-behaviour/matrix.sh
#
# The eval() used below asserts on a JSON document produced by our own binary
# inside this script; it never sees untrusted input.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="$ROOT/target/release/mendicant-agent"
SCHEMA="$ROOT/schemas/host-inventory.schema.json"
PY="${PYTHON:-python3}"
WORK="$(mktemp -d)"
REAL="$WORK/realbin"
mkdir -p "$REAL"

pass=0; fail=0
EXTRA_BWRAP=()
note() { echo "PASS  $*"; pass=$((pass+1)); }
bad()  { echo "FAIL  $*"; fail=$((fail+1)); }

command -v bwrap >/dev/null || { echo "bwrap is required"; exit 77; }
[ -x "$BIN" ] || { echo "build first: cargo build --workspace --release"; exit 1; }

for tool in bash cat cp sh sleep awk head tr; do
  src="$(command -v "$tool" 2>/dev/null)" && cp -L "$src" "$REAL/$tool"
done
chmod +x "$REAL"/* 2>/dev/null || true

mkfb() {
  local d="$WORK/fb-$1"
  mkdir -p "$d"; cp -L "$REAL"/* "$d"/ 2>/dev/null || true
  echo "$d"
}

run_agent() {
  local fb="$1" out="$2"; shift 2
  bwrap --bind / / --tmpfs /usr/bin --ro-bind "$fb" /usr/bin \
        --dev-bind /dev /dev --proc /proc --unshare-net "${EXTRA_BWRAP[@]}" \
        "$BIN" "$@" > "$out" 2>"$out.err"
}

assert() {
  local name="$1" out="$2" expr="$3"
  if [ ! -s "$out" ]; then bad "$name (no output)"; return; fi
  if "$PY" -c '
import json,sys
expr=sys.argv[2]
d=json.load(open(sys.argv[1])); pi=d.get("package_inventory",{})
sys.exit(0 if eval(expr, {"pi": pi, "d": d}) else 1)' "$out" "$expr"; then
    note "$name"
  else
    bad "$name"; echo "      expected: $expr"
    "$PY" -c 'import json,sys;print("      got:", json.dumps(json.load(open(sys.argv[1]))["package_inventory"])[:300])' "$out"
  fi
}

schema_ok() {
  "$PY" - "$SCHEMA" "$2" <<'EOF' && note "schema valid: $1" || bad "schema invalid: $1"
import json,sys
from jsonschema import Draft202012Validator
s=json.load(open(sys.argv[1])); i=json.load(open(sys.argv[2]))
sys.exit(0 if not list(Draft202012Validator(s).iter_errors(i)) else 1)
EOF
}

echo "### 1 dpkg: realistic output (epoch, +, arch all, non-installed states)"
FB=$(mkfb dpkg)
cat > "$FB/dpkg-query" <<'EOS'
#!/usr/bin/bash
printf 'installed\tlibc6\t2.36-9+deb12u4\tamd64\n'
printf 'installed\tg++\t4:12.2.0-3\tamd64\n'
printf 'installed\tbash\t5.2.15-2+b2\tamd64\n'
printf 'config-files\toldpkg\t1.0\tamd64\n'
printf 'installed\tca-certificates\t20230311\tall\n'
printf 'deinstall\trm-me\t0.1\tamd64\n'
EOS
chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/1.json"
assert "dpkg: 4 installed records" "$WORK/1.json" "pi['manager']=='dpkg' and pi['count']==4 and pi['warning'] is None"
assert "dpkg: non-installed states dropped" "$WORK/1.json" "sorted(p['name'] for p in pi['packages'])==['bash','ca-certificates','g++','libc6']"
assert "dpkg: epoch preserved" "$WORK/1.json" "[p['version'] for p in pi['packages'] if p['name']=='g++']==['4:12.2.0-3']"
schema_ok "1" "$WORK/1.json"

echo "### 2 dpkg: empty list with an existing (empty) status database"
FB=$(mkfb empty); printf '#!/usr/bin/bash\nexit 0\n' > "$FB/dpkg-query"; chmod +x "$FB/dpkg-query"
: > "$WORK/empty-status"
EXTRA_BWRAP=(--tmpfs /var/lib --dir /var/lib/dpkg --ro-bind "$WORK/empty-status" /var/lib/dpkg/status)
run_agent "$FB" "$WORK/2.json"
EXTRA_BWRAP=()
assert "dpkg: empty list" "$WORK/2.json" "pi['count']==0 and pi['packages']==[] and pi['warning'] is None"
schema_ok "2" "$WORK/2.json"

echo "### 3 dpkg: non-zero exit"
FB=$(mkfb err); printf '#!/usr/bin/bash\nexit 2\n' > "$FB/dpkg-query"; chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/3.json"
assert "dpkg: exit 2 becomes a warning" "$WORK/3.json" "pi['count']==0 and 'exited with status' in (pi['warning'] or '')"
schema_ok "3" "$WORK/3.json"

echo "### 4 dpkg: hangs (15 s deadline)"
FB=$(mkfb hang); printf '#!/usr/bin/bash\ntrap "" TERM\nsleep 60\n' > "$FB/dpkg-query"; chmod +x "$FB/dpkg-query"
t0=$(date +%s); run_agent "$FB" "$WORK/4.json"; t1=$(date +%s); dur=$((t1-t0))
assert "deadline: reported as a warning" "$WORK/4.json" "pi['count']==0 and 'time limit' in (pi['warning'] or '')"
if [ "$dur" -le 20 ]; then note "deadline honoured (${dur}s)"; else bad "deadline exceeded (${dur}s)"; fi
schema_ok "4" "$WORK/4.json"

echo "### 5 dpkg: 150000 records, --max-packages 1000"
FB=$(mkfb big)
cat > "$FB/dpkg-query" <<'EOS'
#!/usr/bin/bash
awk 'BEGIN{for(i=1;i<=150000;i++) printf "installed\tpkg-%06d\t1.0.%d\tamd64\n", i, i}'
EOS
chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/5.json" --max-packages 1000
assert "record cap" "$WORK/5.json" "pi['count']==1000 and pi['truncated'] is True"
schema_ok "5" "$WORK/5.json"

echo "### 6 dpkg: 40 MB of output (32 MiB cap)"
FB=$(mkfb huge)
printf '#!/usr/bin/bash\nhead -c 40000000 /dev/zero | tr "\\0" "a"\n' > "$FB/dpkg-query"
chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/6.json"
assert "output cap" "$WORK/6.json" "pi['count']==0 and 'safety limit' in (pi['warning'] or '')"
schema_ok "6" "$WORK/6.json"

echo "### 7 rpm only"
FB=$(mkfb rpm)
cat > "$FB/rpm" <<'EOS'
#!/usr/bin/bash
printf 'httpd\t2.4.57-11.el9\tx86_64\n'
printf 'kernel\t5.14.0-362.8.1.el9_3\tx86_64\n'
printf 'glibc\t2.34-100.el9_3.2\ti686\n'
EOS
chmod +x "$FB/rpm"
run_agent "$FB" "$WORK/7.json"
assert "rpm adapter" "$WORK/7.json" "pi['manager']=='rpm' and pi['count']==3 and pi['packages'][0]['name']=='httpd'"
schema_ok "7" "$WORK/7.json"

echo "### 8 no package manager"
FB=$(mkfb none); run_agent "$FB" "$WORK/8.json"
assert "missing manager" "$WORK/8.json" "pi['manager'] is None and 'no supported package manager' in (pi['warning'] or '')"
schema_ok "8" "$WORK/8.json"

echo "### 9 dpkg and rpm present"
FB=$(mkfb both)
printf '#!/usr/bin/bash\nprintf "installed\\tdpkgpkg\\t1\\tamd64\\n"\n' > "$FB/dpkg-query"
printf '#!/usr/bin/bash\nprintf "rpmpkg\\t2\\tx86_64\\n"\n' > "$FB/rpm"
chmod +x "$FB/dpkg-query" "$FB/rpm"
run_agent "$FB" "$WORK/9.json"
assert "dpkg precedence" "$WORK/9.json" "pi['manager']=='dpkg' and pi['packages'][0]['name']=='dpkgpkg'"

echo "### 10 malformed rows"
FB=$(mkfb malformed)
cat > "$FB/dpkg-query" <<'EOS'
#!/usr/bin/bash
printf 'installed\tlibc6\t2.36\tamd64\n'
printf 'broken line without tabs\n'
printf '\n'
printf 'installed\tca-certificates\t20230311\tall\n'
EOS
chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/10.json"
assert "malformed rows dropped" "$WORK/10.json" "pi['count']==2"
schema_ok "10" "$WORK/10.json"

# 11: neither /etc/os-release nor the kernel release is readable. The report
# must still be produced, with null metadata instead of a crash or a guess.
echo "### 11 system metadata unavailable"
FB=$(mkfb noinfo)
EXTRA_BWRAP=(--tmpfs /etc --tmpfs /proc/sys/kernel)
run_agent "$FB" "$WORK/11.json"
EXTRA_BWRAP=()
if [ -s "$WORK/11.json" ]; then
  assert "metadata missing -> null, no crash" "$WORK/11.json" \
    "d['os_pretty_name'] is None and d['kernel_release'] is None and pi['manager'] is None"
  schema_ok "11" "$WORK/11.json"
else
  bad "metadata missing -> no output at all"
fi

# 12: the collector must not inherit the caller's environment. DPKG_ADMINDIR
# redirects the package database and LC_ALL changes sorting and error text.
echo "### 12 collector ignores the caller environment"
FB=$(mkfb enviso)
cat > "$FB/dpkg-query" <<'EOS'
#!/usr/bin/bash
printf 'installed\t%s\t1\tamd64\n' "${DPKG_ADMINDIR:-unset}"
printf 'installed\t%s\t1\tamd64\n' "${LC_ALL:-unset}"
EOS
chmod +x "$FB/dpkg-query"
EXTRA_BWRAP=(--setenv DPKG_ADMINDIR /tmp/hostile-admindir --setenv LC_ALL de_DE.UTF-8)
run_agent "$FB" "$WORK/12.json"
EXTRA_BWRAP=()
assert "environment not inherited" "$WORK/12.json" \
  "pi['packages'][0]['name']=='unset' and pi['packages'][1]['name']=='C'"
schema_ok "12" "$WORK/12.json"

# 13: an empty result without a status database must not look like a clean,
# empty system. dpkg-query exits 0 and prints nothing in that case.
echo "### 13 empty result without a dpkg status database"
FB=$(mkfb nodb); printf '#!/usr/bin/bash\nexit 0\n' > "$FB/dpkg-query"; chmod +x "$FB/dpkg-query"
run_agent "$FB" "$WORK/13.json"
assert "missing status db is flagged, not silently empty" "$WORK/13.json" \
  "pi['count']==0 and 'status database not found' in (pi['warning'] or '')"
schema_ok "13" "$WORK/13.json"

rm -rf "$WORK"
echo
echo "===== PASS=$pass FAIL=$fail ====="
[ "$fail" -eq 0 ] || exit 1
