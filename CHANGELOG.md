# Changelog

All notable project changes are recorded here. The project is pre-alpha; versions are not stable releases yet.

## Unreleased — Phase 1 Linux prototype

- Added a read-only Linux inventory CLI in Rust.
- Added dpkg and RPM package inventory adapters with record, output-size, and execution-time limits.
- Added host inventory and defensive finding JSON Schemas.
- Added synthetic schema fixtures, schema validation, CI, Dependabot, and local validation commands.
- Added architecture, threat model, privacy, roadmap, contribution, security, and publication documentation.
- No network communication, endpoint enrollment, remediation, or validation worker is implemented.

### Fixed

- `cargo fmt --all -- --check` failed on the RPM query argument array; the tree is now formatted and CI enforces it.
- The 15-second collector deadline did not actually bound runtime: on timeout the stdout reader thread was joined, and a reader blocked on an open pipe turned a 15-second limit into an unbounded wait (observed: 60 s). The same unbounded join existed when the child exited while a descendant still held the pipe. The collector now waits for exit status and output under a single deadline and detaches the reader instead of joining it. Two regression tests cover both paths.

### Added after review

- `Cargo.lock`, so the audited dependency set is reproducible.
- Validation record `docs/PHASE_1_VALIDATION.md` with the full check matrix.

### Audit follow-up

- Fixed: collector subprocesses inherited the caller's environment. A wrapper could set `DPKG_ADMINDIR` (or an `rpm` config path, or `HOME` with `~/.rpmmacros`) and silently change which package database the agent reads, or set `LC_ALL` and change locale-dependent output. The collector now runs with a cleared environment and a fixed `C` locale; two regression tests and behaviour-matrix case 12 cover it.
- Added `scripts/check_project.py`: internal Markdown links, YAML, TOML, JSON and shell syntax are now checked in CI and in `make check`.
- Added `scripts/check_advisories.py` and a separate CI job: every locked crate is checked against OSV, and a failed query exits non-zero instead of looking green.
- Behaviour matrix extended to 12 cases, including unreadable system metadata and caller-environment isolation.

### Cross-distribution validation
- Added `tests/cross-distro/` with real Debian, Ubuntu and Rocky Linux binaries and package indexes (8 scenarios).
- Fixed: an empty `dpkg-query` result with no status database is now reported as a warning instead of a clean empty inventory.
- Behaviour matrix gained case 13 for the missing status database.

### Phase 2 — OSV/KEV matching (pre-alpha, not released)
- Added `vuln-check` with dpkg/rpm version ordering implemented in Rust and verified against dpkg 1.23 and rpm 4.16.
- Added the OSV query-batch adapter: batches of at most 1000, request-order mapping, per-query pagination, targeted detail fetch, retries with backoff, visible 400/429/5xx.
- Added the CISA KEV importer with count verification, CVE format checks and duplicate detection.
- Added a bounded, atomic, hash-verified cache and the four verdict states plus a stale flag.
- Online mode is opt-in; `--dry-run` prints the payload and sends nothing.
- Fixed during implementation: OSV ecosystem names carry the release (`Debian:12`), ranges outrank the `versions` list, and offline without a cached answer is `unknown` rather than `no_known_match`.
