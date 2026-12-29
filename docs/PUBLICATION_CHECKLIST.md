# GitHub Publication Checklist

## Prepared locally

- [x] Project concept and scope
- [x] Architecture and trust boundaries
- [x] Threat model and non-negotiable safeguards
- [x] Linux-first milestone roadmap
- [x] Apache-2.0 license text
- [x] Read-only Rust agent scaffold
- [x] Finding JSON Schema draft
- [x] CI workflow, issue template, security and contribution policies
- [x] Local validation script and Makefile targets
- [x] Privacy/data-handling note and GitHub upload guide
- [x] Dependabot configuration for Cargo and GitHub Actions
- [x] Synthetic JSON fixtures and schema-validation script
- [x] Release status and changelog

## Before creating the public repository

- [ ] Complete trademark/naming review for “Mendicant Bias” and decide whether to retain it as the public brand or keep it as an internal codename.
- [ ] Choose the GitHub owner (personal account or organization) and confirm repository slug availability.
- [ ] Add at least two maintainers or define a recovery/ownership plan.
- [ ] Set repository visibility to Public only after reviewing all contents and metadata.
- [ ] Enable private vulnerability reporting where available.
- [ ] Protect the default branch and require CI checks and review for changes.
- [ ] Configure least-privilege GitHub Actions permissions and pin third-party actions to reviewed immutable references before production use.
- [ ] Add a verified security contact and maintainer contact.
- [ ] Decide whether to use GitHub Discussions and issue templates for community support.
- [ ] Have an independent security reviewer inspect the initial agent and threat model.

## First public release gate

- [ ] CI is green from a clean GitHub checkout.
- [ ] Rust formatting, tests, and Clippy pass.
- [ ] Linux support matrix and known limitations are documented.
- [ ] No secrets, private data, or copyrighted third-party datasets are committed.
- [ ] Release artifacts are built reproducibly where practical and signed.
- [ ] Release notes explicitly state that the software is experimental and not production-ready.

## Current status

The source tree is published as a public repository on branch `main`, and the first CI run is the release gate. Items above that depend on the hosting account — trademark review, maintainer recovery plan, branch protection, private vulnerability reporting, verified security contact — are still open and are tracked as repository settings work, not as code work.

## Verified before publication

- [x] `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --workspace --release` with stable Rust 1.101.0
- [x] `Cargo.lock` generated and committed
- [x] JSON Schema and fixture validation, including the negative test
- [x] Isolated Linux behaviour matrix (dpkg, rpm, missing manager, empty list, error exit, timeout, oversized output, 150k records, malformed rows)
- [x] OSV advisory query over the lockfile — no known vulnerabilities
- [x] `gitleaks` secret scan — no leaks
- [ ] Real Debian/Ubuntu and RPM-based host run
- [ ] Independent security review
