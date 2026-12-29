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
