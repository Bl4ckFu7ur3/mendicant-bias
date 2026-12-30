# Release status

**Project:** Mendicant Bias  
**Development state:** pre-alpha  
**Current milestone:** Phase 1 — Linux read-only inventory  
**Current package version:** `mendicant-agent 0.1.0` (development version, not a stable release)
**Phase 2:** implemented and technically validated, **not released for production** — see [PHASE_2_IMPLEMENTATION.md](PHASE_2_IMPLEMENTATION.md) and the four release stages in [PHASE_2_RELEASE_GATES.md](PHASE_2_RELEASE_GATES.md)
**Phase 3:** architecture specification only, no code — see [PHASE_3_ARCHITECTURE.md](PHASE_3_ARCHITECTURE.md)

## Completed

- Linux inventory CLI source and bounded dpkg/RPM package-query adapters.
- Thirteen Rust unit tests: package parsing, output truncation, JSON escaping, command-line validation, and two regression tests that pin the collector deadline.
- `Cargo.lock` committed, so the dependency set is reproducible.
- Host inventory and finding schemas.
- Synthetic fixtures and a JSON Schema Draft 2020-12 validator.
- GitHub Actions CI, Dependabot, issue/PR templates, and local `make check` entry point.
- Architecture, threat model, data-handling note, contribution policy, security policy, and validation record ([PHASE_1_VALIDATION.md](PHASE_1_VALIDATION.md)).
- Local verification with stable Rust 1.101.0: formatting, tests, Clippy with warnings denied, and release build all pass.
- OSV advisory query over the lockfile: no known vulnerabilities in the 11 locked crates; `gitleaks` found no secrets.

## Still required before Phase 1 can be called complete

1. Run the agent on a real Debian/Ubuntu host and at least one real RPM-based distribution, and review the real output locally before sharing it. Behaviour is currently verified against controlled stand-ins inside an isolated namespace plus one real Arch-based host.
2. Review the initial agent and its privacy boundaries independently.
3. Keep the GitHub Actions run green from a clean checkout.

## Publication state

The source tree is published as a public repository on branch `main`. No release tag and no release binary exist; the repository is a pre-alpha scaffold and must not be described as production-ready.

The name “Mendicant Bias” remains a working name pending trademark/naming review. The repository must not be presented as affiliated with Halo or Microsoft.
