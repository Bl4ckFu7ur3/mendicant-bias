#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

printf '%s\n' '==> Validate JSON schemas and synthetic fixtures'
python3 scripts/validate_schemas.py

printf '%s\n' '==> Check configuration and documentation'
python3 scripts/check_project.py

printf '%s\n' '==> Scan for committed secrets'
python3 scripts/check_secrets.py --selftest
python3 scripts/check_secrets.py

printf '%s\n' '==> Validate the OpenAPI contract (3.1)'
python3 scripts/validate_openapi.py

printf '%s\n' '==> Check Rust formatting'
cargo fmt --all -- --check

printf '%s\n' '==> Run workspace tests'
cargo test --workspace

printf '%s\n' '==> Run Clippy with warnings denied'
cargo clippy --workspace --all-targets -- -D warnings

printf '%s\n' '==> Build release binary'
cargo build --workspace --release

printf '%s\n' '==> All available project checks passed'
