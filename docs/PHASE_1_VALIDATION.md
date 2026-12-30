# Phase 1 — implementation and validation record

## Scope

The first Linux-agent increment is a local-only, unprivileged inventory CLI. It emits:

- platform and CPU architecture;
- `/etc/os-release` `PRETTY_NAME`, where available;
- `/proc/sys/kernel/osrelease`, where available;
- installed package name, version, and architecture from `dpkg-query` or `rpm`;
- collection timestamp, package-manager status, truncation status, and non-sensitive error text.

It does not collect hostnames, usernames, IP addresses, device identifiers, running processes, browser data, credentials, or file contents. It does not open network connections or write to the host. Package inventory can be skipped with `--no-packages`.

## Resource and privilege boundaries

- No root privilege is required by the agent.
- Package-manager executables are selected from fixed absolute paths and receive fixed arguments; no shell is invoked.
- Standard input and standard error of collector processes are discarded.
- Stdout capture is limited to 32 MiB and is held in memory; nothing is written to disk.
- The entire collector interaction — process exit plus stdout capture — is bounded by a 15-second deadline. A collector that exceeds it is killed and reported as a warning.
- Package output is limited to 100,000 records by default and can be lowered with `--max-packages`.
- The agent only reads OS metadata and invokes read-only package query operations.

## Validation performed

Environment: CachyOS (Arch-based, kernel 7.4.0), Rust 1.101.0 stable with `rustfmt` and `clippy`.

### Rust workspace

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | pass (after fixing one unformatted `rpm_args` array literal) |
| Tests | `cargo test --workspace` | pass — 13 tests |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | pass, no warnings |
| Release build | `cargo build --workspace --release` | pass |
| Lockfile | `cargo generate-lockfile` | `Cargo.lock` generated and committed |

### Schemas and configuration

| Check | Result |
|---|---|
| Workspace and crate manifests parse as TOML | pass |
| `scripts/validate_schemas.py` (Draft 2020-12, format checks) | pass — 2 schemas, 3 fixtures, 1 negative test |
| GitHub Actions workflow, Dependabot config, issue template parse as YAML | pass |
| `bash -n scripts/check.sh` | pass |
| Documented internal links | reviewed manually, all resolve within the repository |

### Linux behaviour matrix

The matrix runs the real release binary inside a `bubblewrap` namespace whose `/usr/bin` is populated with a controlled `dpkg-query` / `rpm` stand-in, with an unshared network namespace. The host is never modified and no third-party system is involved. Case 0 runs against the real host. It is reproducible: `tests/linux-behaviour/matrix.sh`, run against a release build, requires `bwrap` and `jsonschema`.

| # | Scenario | Expectation | Result |
|---|---|---|---|
| 0 | Real Arch-based host, no dpkg/rpm present | `manager: null`, warning `no supported package manager found` | pass |
| 1 | dpkg output with epoch, `+`, `~`, arch `all`/`armhf`, non-installed states | 6 installed records, non-installed filtered, versions preserved verbatim | pass |
| 2 | dpkg returns an empty list | `count: 0`, `truncated: false`, no warning | pass |
| 3 | dpkg exits with status 2 | `count: 0`, warning contains `exited with status` | pass |
| 4 | dpkg hangs indefinitely | agent returns after ~15 s with a `time limit` warning | pass (after fix, see below) |
| 5 | 150,000 packages with `--max-packages 1000` | `count: 1000`, `truncated: true` | pass |
| 6 | dpkg emits 40 MB | capture aborted, warning contains `safety limit` | pass |
| 7 | RPM only (no dpkg) | `manager: rpm`, 3 records parsed | pass |
| 8 | No package manager at all | warning, `manager: null` | pass |
| 9 | dpkg and rpm both present | dpkg takes precedence | pass |
| 10 | Malformed lines, blank lines, `+`/`:`/`~` in identifiers | malformed lines dropped, valid rows kept | pass |
| 11 | `/etc/os-release` and the kernel release are unreadable | report still emitted, both metadata fields `null`, no crash | pass |
| 12 | Caller exports `DPKG_ADMINDIR` and `LC_ALL=de_DE.UTF-8` | collector sees `unset` and `C` — no inheritance | pass |

Every JSON output in the matrix was additionally validated against `schemas/host-inventory.schema.json`.

### Dependency and secret review

| Check | Result |
|---|---|
| OSV advisory query for all 11 locked crates | 0 known vulnerabilities |
| `gitleaks dir` over the source tree | no leaks found (25.4 MB scanned) |
| Manual review of workflows, scripts, fixtures for credentials | none present |

### Not performed

- Execution on a real Debian/Ubuntu host and a real RPM-based host. Only controlled stand-ins inside a namespace were used, plus one real Arch-based host. This remains the strongest known gap; see the exit gate.
- `cargo audit` was not installed; the equivalent OSV advisory query over the generated `Cargo.lock` was used instead.
- Independent security review by a second person.

## Defects found and corrected

### D1 — Formatting check failed

`cargo fmt --all -- --check` reported one diff in `collect_dpkg`/`collect_rpm` argument construction. The array literal was reformatted. CI enforces this check, so an unformatted tree would have failed the first pipeline run.

### D2 — The 15-second timeout did not bound the agent

**Impact:** the agent could block far beyond its documented deadline. Two paths existed in `run_read_only_command`:

1. On timeout the code killed the child and then joined the stdout-reader thread. That thread only returns at EOF, which never arrives while any descendant process still holds the pipe open. The measured run took 60 s with a 15 s limit.
2. If the child exited but the reader thread was still blocked, the code joined it with no deadline at all, which could stall the agent indefinitely.

**Correction:** the collector is now a single loop that ends only when both the exit status and the captured output are available, and every wait is bounded by one deadline. On expiry the child is killed and the reader thread is detached instead of joined. Two regression tests were added (`hanging_collector_is_abandoned_at_the_deadline`, `inherited_stdout_holder_cannot_stall_the_collector`); both fail against the previous implementation and pass now, with the full suite finishing in about one second instead of twenty.

### Remaining risk (documented, not fixed)

`child.kill()` signals only the direct child. A descendant of a collector wrapper can survive the timeout as an orphan until it finishes on its own. Real `dpkg-query` and `rpm` do not fork, so this does not affect a stock system; it matters only if the absolute path is replaced by a wrapper script. Fixing it would require putting the child in its own process group and signalling the group, which needs either a `libc` dependency or `unsafe` FFI — a larger decision than this increment warrants. The agent itself no longer waits for such a process.

## Cross-distribution validation (2026-12-30)

Real distribution binaries and package indexes instead of stubs: Debian 12
(63,436 packages), Ubuntu 24.04 LTS and Rocky Linux 9.5 with a genuine rpm
database. 22 checks, 0 failures. Full method, cases and limits in
[CROSS_DISTRO_RESULTS.md](CROSS_DISTRO_RESULTS.md) and `tests/cross-distro/`.

One additional defect was found and fixed there:

### D3 — An empty dpkg result looked like a clean, empty system

`dpkg-query` exits 0 and prints nothing when `/var/lib/dpkg` is empty or the status
database is missing. The agent reported `count: 0, warning: null`, which is
indistinguishable from a system without packages. In Phase 2 that would have
produced a silent `no_known_match` for the whole machine.

Fix: an empty result is now flagged when `/var/lib/dpkg/status` does not exist.
Behaviour-matrix case 13 and cross-distro case D6 cover it.

### Still open after this pass

- No fully installed system (triggers, maintainer scripts, file lists).
- No SELinux/AppArmor enforcement during the tests.
- No independent review.

## Audit pass (2026-12-30)

A second, adversarial pass over the published tree found one real defect and three gaps in the verification chain.

### A1 — Collectors inherited the caller's environment (fixed)

`Command::new(executable)` passed the whole parent environment to `dpkg-query` and `rpm`. Proven in an isolated namespace: with `DPKG_ADMINDIR` set by the caller, the stub collector received the value verbatim. Consequences:

- `DPKG_ADMINDIR` redirects which package database is read, so a wrapper script, cron entry or service unit can silently substitute the inventory.
- `HOME` matters for `rpm`, which reads `~/.rpmmacros`; `%_dbpath` there redirects the RPM database.
- `LC_ALL`/`LANG` change message language and collation, so output is not reproducible across hosts.

This is not a privilege escalation — the agent runs unprivileged — but it defeats the purpose of an inventory that later drives vulnerability verdicts: a manipulated inventory yields false `not_affected` findings.

Fix: `.env_clear()` plus `.env("LC_ALL","C")`, `.env("LANG","C")`, `.env("PATH","/usr/bin:/bin")`. Regression tests `collector_does_not_inherit_the_caller_environment` and `collector_forces_a_stable_locale`; both were verified to fail against the previous implementation (`leaked|unset|de_DE.UTF-8` instead of `unset|unset|C`) and pass with the fix. Matrix case 12 covers it end to end.

### A2 — CI did not check documentation or configuration (fixed)

Links, YAML, TOML and shell syntax were verified by hand but not enforced. `scripts/check_project.py` now checks internal Markdown links, YAML, TOML, JSON and `bash -n` over all scripts; it runs in `make check` and in CI. Negative tests confirmed it fails on a broken link and on invalid YAML.

### A3 — Dependency advisories were not gated (fixed)

The audit queries were run manually. `scripts/check_advisories.py` now asks OSV for every locked crate and exits non-zero on a finding or on a failed query, as a separate CI job. Negative test: a lock entry rewritten to `time 0.1.44` produces exit 1 with `RUSTSEC-2020-0071` and `GHSA-wcg3-cvx6-7396`.

### A4 — Missing-permission and missing-metadata behaviour was untested (fixed)

Matrix case 11 hides `/etc/os-release` and the kernel release: the agent still emits a schema-valid report with `null` metadata instead of crashing or inventing values.

### Reviewed and left unchanged

- `read_pretty_name` slices `&value[1..len-1]` only when both ends are ASCII quotes, so the slice cannot split a multi-byte character.
- The dpkg/RPM format strings carry `\\t` in Rust source, which becomes `\t` for the collector — verified byte-wise with `hexdump`, not assumed.
- `dpkg` is tried before `rpm`; a failing dpkg does not fall back to rpm. Intended: a host with a broken dpkg should report that, not silently use a different database.
- Truncation, record cap, output cap and the 15-second deadline behave as documented (cases 4-6).

### Still not performed

- Real Debian/Ubuntu and RPM-based host runs.
- Independent review by a second person.

## Exit gate

Do not begin OSV/KEV vulnerability matching until CI is green from a clean checkout, package-manager behaviour has been checked on at least one real Debian/Ubuntu and one real RPM-based host, and the emitted inventory has received an independent privacy review.
