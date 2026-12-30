# Cross-distribution validation

These tests run the release agent against **genuine distribution binaries and
metadata**. They are deliberately not mocks: `dpkg-query` is the real package
from the distribution's own repositories, and `rpm` reads a real rpm database.

## What is real, what is synthetic

| Part | Origin |
|---|---|
| `dpkg-query` binary | official package from the CachyOS/Arch `dpkg` package, itself built from Debian's dpkg |
| Debian 12 package index | `deb.debian.org` → `dists/bookworm/main/binary-amd64/Packages.xz` (63,436 unique packages) |
| Ubuntu 24.04 package index | `archive.ubuntu.com` → `dists/noble/main/binary-amd64/Packages.xz` (6,099 packages) |
| `rpm` binary and libraries | official Rocky Linux 9 BaseOS packages |
| Rock rpm database | 42 real Rocky packages written with `rpm -i --justdb` |
| **Installation state** | **synthetic** — which packages are marked `install ok installed` is generated, because no package was installed on a real system |

So the parser sees real names, real versions (epoch, `+`, `~`, `.el9`, arch
`all`/`amd64`/`x86_64`), but the set of installed packages is chosen by the test.
`build_status.py` documents this in the generated file itself.

## Cases

| ID | Distribution | Expectation |
|---|---|---|
| D1 | Debian 12, 1800 installed of 63k | `dpkg`, count 1800, no truncation, epoch versions preserved, schema valid |
| D2 | Debian 12, all packages installed | count > 60000, no truncation, runtime measured |
| D3 | Debian 12 with `--max-packages 1000` | count 1000, `truncated: true` |
| D4 | Ubuntu 24.04 LTS | `dpkg`, count 1200, OS name from os-release |
| D5 | Debian, status database unreadable (`chmod 000`) | warning, no crash, schema valid |
| D6 | Debian, `dpkg` directory empty | empty result **with a warning** (see below) |
| R1 | Rocky Linux 9, real rpmdb (42 packages) | `rpm`, count > 30, `version-release` kept |
| R2 | Rocky Linux 9 with `--max-packages 10` | count 10, `truncated: true` |

## How the sandbox works

`bubblewrap` mounts the prepared root filesystem with an unshared network
namespace. For Debian/Ubuntu the host root is used and only `/usr/bin`,
`/var/lib/dpkg` and `/etc/os-release` are overlaid, so the agent runs against the
host's glibc with the real `dpkg-query`. For Rocky the whole root filesystem is
the extracted distribution, so the agent must be statically linked
(`--target x86_64-unknown-linux-musl`) — glibc 2.34 in Rocky versus a newer glibc
on the host.

Two bubblewrap details that cost time and are worth remembering:

- `--ro-bind` cannot create a file at a path that does not exist on the host, so
  `/usr/bin/dpkg-query` must be bind-mounted as a **directory** (`--tmpfs
  /usr/bin` first).
- `/lib64` (the loader path) only exists if the extracted filesystem keeps the
  merged-`/usr` symlinks `bin`, `lib`, `lib64`, `sbin`; without them every exec
  fails with a bare `No such file or directory`.

## What these tests do NOT prove

- **Not a fully installed system.** Triggers, maintainer scripts, file lists and
  `dpkg --verify` behaviour are not exercised. The status database is
  constructed, not produced by real installations.
- **No LSM.** SELinux and AppArmor policies are not active in these namespaces;
  behaviour under a confined profile is untested.
- **No virtual machine or container.** These are namespace tests with real
  binaries — closer to a real system than a stub, but not identical to one.
- **No other distributions.** Alpine (apk), openSUSE (zypp) and Arch (pacman)
  have no adapter in Phase 1 by design.

## Running

```bash
cargo build --workspace --release
cargo build --release --target x86_64-unknown-linux-musl   # optional, enables the RPM cases

tests/cross-distro/run.sh --fetch     # downloads indexes, dpkg and the Rocky package set
tests/cross-distro/run.sh             # runs D1-D6 and R1-R2
```

Both steps need network access for the download. `--fetch` is not part of CI: CI
must not depend on distribution mirrors being reachable.
