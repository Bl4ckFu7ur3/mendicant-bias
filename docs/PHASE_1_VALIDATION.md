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
| Tests | `cargo test --workspace` | pass — 11 tests |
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

## Exit gate

Do not begin OSV/KEV vulnerability matching until CI is green from a clean checkout, package-manager behaviour has been checked on at least one real Debian/Ubuntu and one real RPM-based host, and the emitted inventory has received an independent privacy review.
