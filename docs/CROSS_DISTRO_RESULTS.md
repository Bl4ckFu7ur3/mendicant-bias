# Cross-distribution test results

Run date: 2026-12-30 · Host: CachyOS, kernel 7.4.0 · Rust 1.101.0

Method: `tests/cross-distro/run.sh` — the release agent against real
`dpkg-query` (Arch-built dpkg 1.23.12, Debian lineage) and real `rpm`
(4.16.1.3 from Rocky Linux 9) over genuine distribution package indexes. The
installation state is synthetic; see `tests/cross-distro/README.md` for what that
means.

## Result

| Case | Distribution | Result | Measured |
|---|---|---|---|
| D1 | Debian 12 (bookworm), 1800 of 63,436 packages marked installed | pass | count 1800, no warning, epoch versions (`1:0.13-2`) preserved |
| D2 | Debian 12, complete index | pass | count 63,436, parsed in 1 s |
| D3 | Debian 12, `--max-packages 1000` | pass | count 1000, `truncated: true` |
| D4 | Ubuntu 24.04 LTS (noble), 1200 of 6,099 | pass | count 1200, `os_pretty_name` = "Ubuntu 24.04.1 LTS" |
| D5 | Debian, status database 000 permissions | pass | warning instead of a crash, schema valid |
| D6 | Debian, empty `/var/lib/dpkg` | pass | empty inventory **with** an explicit warning |
| R1 | Rocky Linux 9.5, real rpmdb with 42 packages | pass | `manager: rpm`, count 42, `version-release` intact |
| R2 | Rocky Linux 9.5, `--max-packages 10` | pass | count 10, `truncated: true` |

Total: **22 checks, 0 failures** (each case also validates its JSON against
`schemas/host-inventory.schema.json`).

## Defect found by these tests

D6 exposed a real problem: when `/var/lib/dpkg` is empty or missing,
`dpkg-query` exits successfully and prints nothing. The agent reported
`count: 0, warning: null` — indistinguishable from "this system has no packages
installed". For Phase 2 that would have become a silent `no_known_match` for the
entire system.

Fix: when the result is empty and `/var/lib/dpkg/status` does not exist, the
inventory carries an explicit warning instead of pretending to be a clean empty
system. The behaviour matrix gained case 13 for it; D6 covers it against the real
`dpkg-query`.

## Not covered

- No real installation: no triggers, maintainer scripts or file lists.
- No SELinux/AppArmor enforcement inside the namespace.
- No virtual machine, no container runtime.
- Alpine, openSUSE, Arch have no package-manager adapter in Phase 1.

These remain open items and are not claimed as done.
