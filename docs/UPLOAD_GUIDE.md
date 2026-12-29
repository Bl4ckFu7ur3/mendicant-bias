# Publishing and re-publishing this repository

This document describes how the repository is verified and published. It is written for maintainers who need to reproduce the process — for a fork, a successor repository, or a full re-upload from the source archive.

## 1. Verify the source tree before any push

Install a stable Rust toolchain with `rustfmt` and `clippy`, plus Python 3, then run:

```bash
python3 -m pip install -r requirements-ci.txt
cargo generate-lockfile     # only if Cargo.lock is missing
make check                  # schema validation, fmt, tests, clippy
cargo build --workspace --release
```

`Cargo.lock` is committed, so a normal build reproduces the dependency set that was audited. Do not ignore a failing test or lint; fix it before publishing.

Recommended, in addition:

```bash
cargo install cargo-audit && cargo audit     # or query OSV for every locked crate
gitleaks dir . --no-banner                   # secret scan
```

## 2. Create the repository

Suggested description: `Open-source defensive cyber intelligence and validation network; Linux-first local inventory prototype.` Suggested topics: `cybersecurity`, `defensive-security`, `vulnerability-management`, `security-intelligence`, `rust`, `linux`.

Create `mendicant-bias` under the intended account or organization. Do not initialize it with a README, license, or `.gitignore` — those files belong to this tree. Check first whether a repository of that name already exists and whether it is empty; never overwrite foreign content.

## 3. Initialize and push

```bash
git init -b main
git add .
git status --short        # confirm nothing unintended is staged
git commit -m "Initial Mendicant Bias project scaffold"
git remote add origin https://github.com/<OWNER>/mendicant-bias.git
git push -u origin main
```

Use the GitHub CLI (`gh auth login`, then `gh repo create <OWNER>/mendicant-bias --public --source=. --push`) or an existing credential helper. Never place a personal access token in the repository, a command history, or a source file.

## 4. Check CI

The `CI` workflow runs on push: schema and fixture validation, `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and a release build. Do not mark Phase 1 complete while the workflow is red.

## 5. Harden repository settings

After the first successful run:

- enable private vulnerability reporting if available;
- protect `main` and require CI before merging;
- require review for security-sensitive changes;
- keep GitHub Actions permissions read-only unless a workflow needs more;
- add trusted maintainers and a verified security contact;
- review the project name before promoting it as a commercial brand.

## Status note

The tree is verified locally with stable Rust 1.101.0 (format, tests, Clippy, release build) and validated by an isolated Linux behaviour matrix. See [PHASE_1_VALIDATION.md](PHASE_1_VALIDATION.md) for the exact checks, the two defects that were corrected, and the remaining gaps — notably that no real Debian/Ubuntu or RPM-based host has been exercised yet.
