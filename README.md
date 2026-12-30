# Mendicant Bias

**A community-driven defensive cyber intelligence and validation network.**

Mendicant Bias is an open-source project exploring how endpoint agents, shared security knowledge, and isolated validation workers can help defenders identify relevant threats and evaluate mitigations faster—without surrendering control of their systems.

> **Status: pre-alpha / early scaffold.** This repository is not production-ready and must not be used as an endpoint protection product. The current Linux agent is a tiny read-only demonstration; it does not detect malware, apply patches, or communicate with a server.

## Project decisions

| Decision | Selection |
|---|---|
| Project name | Mendicant Bias |
| Architecture | Hybrid: local-first agents + coordinated shared services + federated contributors |
| First platform | Linux |
| License | Apache-2.0 |

## What the project is—and is not

Mendicant Bias aims to:

- correlate public vulnerability information with software actually present on an enrolled Linux device;
- publish structured, evidence-backed defensive findings;
- let independent contributors validate mitigations in disposable, authorized test environments;
- distribute signed intelligence and declarative defensive guidance;
- keep endpoint owners in control of telemetry, sharing, and remediation.

It is **not** intended to scan third-party systems, deploy exploit code, provide offensive operations, or execute arbitrary AI-generated shell commands. Production changes require explicit local approval.

## Start here

- [Project concept](docs/CONCEPT.md)
- [Current release status](docs/RELEASE_STATUS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Master plan](docs/MASTER_PLAN.md) — product vision and roadmap (target state)
- [Project structure](docs/PROJECT_STRUCTURE.md) — planned layout, explicitly a target state
- [Documentation index](docs/README.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Phase 1 validation record](docs/PHASE_1_VALIDATION.md)
- [Cross-distribution results](docs/CROSS_DISTRO_RESULTS.md)
- [Phase 2 specification — OSV/KEV matching](docs/PHASE_2_SPEC.md)
- [Phase 2 decisions](docs/PHASE_2_DECISIONS.md)
- [Phase 2 execution plan](docs/PHASE_2_EXECUTION_PLAN.md)
- [Architecture decisions](docs/DECISIONS.md)
- [Data handling and privacy](docs/PRIVACY.md)
- [GitHub upload guide](docs/UPLOAD_GUIDE.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Support](SUPPORT.md)

## Linux agent scaffold

Requires a stable Rust toolchain, Python 3, and the development dependency in `requirements-ci.txt` for schema checks.

```bash
cargo test --workspace
cargo run -p mendicant-agent

# Run the complete local validation suite
python3 -m pip install -r requirements-ci.txt
make check

# Optional: behaviour matrix for dpkg/RPM handling in an isolated sandbox (needs bubblewrap)
bash tests/linux-behaviour/matrix.sh
```

The pre-alpha prototype prints a JSON inventory containing the OS name, kernel release, CPU architecture, and bounded installed-package inventory where a supported package manager is available. It runs without root privileges, does not make network connections, and does not change the host.

## Design principles

1. **Local-first:** raw host telemetry stays on the endpoint unless the operator opts in.
2. **Evidence before conclusions:** every shared finding carries source references, timestamps, scope, and confidence.
3. **Signed, reviewable artifacts:** signatures prove provenance and integrity, not truth; content still needs validation.
4. **Least privilege:** the agent does not run as root by default and has no general-purpose remote command channel.
5. **Human-controlled remediation:** the MVP is read-only; later changes are staged, approved, monitored, and reversible.
6. **Safe validation:** test only systems and images explicitly owned or authorized by the operator, using isolated workers and bounded test recipes.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Naming note

“Mendicant Bias” is also the name of a fictional AI in the *Halo* universe. This repository uses it as the project's working name at the owner's direction; it is not affiliated with or endorsed by Microsoft, Xbox, or the Halo franchise. A trademark and naming review should be completed before commercial branding, product marketing, or a public hosted service is launched.

### Inventory options

```bash
# Collect OS metadata and installed packages (dpkg-query or rpm, when available)
cargo run -p mendicant-agent

# Skip package enumeration
cargo run -p mendicant-agent -- --no-packages

# Bound the number of returned package records
cargo run -p mendicant-agent -- --max-packages 20000
```

The agent invokes only fixed, read-only package-query commands by absolute path; it does not invoke a shell. Collectors run with a cleared environment — only `LC_ALL=C`, `LANG=C` and `PATH` are set — so a wrapper cannot redirect the package database via `DPKG_ADMINDIR`, `rpm` configuration paths or `HOME`, and locale-dependent output stays stable. Dpkg inventory includes packages whose dpkg status is `installed`; RPM inventory uses `rpm -qa`. Package enumeration is capped at 100,000 records by default, command output is capped at 32 MiB, and the whole package-query interaction (process exit plus stdout capture) is bounded by a 15-second deadline. The agent reports when package enumeration is unavailable or truncated. The output contract is documented in [host-inventory.schema.json](schemas/host-inventory.schema.json).

The inventory is printed to stdout and is not transmitted anywhere. Package names and versions can reveal details of a host, so operators should review output before sharing it.

### Advisory matching (Phase 2, pre-alpha)

`vuln-check` matches the local inventory against OSV advisories and enriches the
result with the CISA KEV catalogue.

```bash
# Default: offline, cache only. Nothing leaves the machine.
cargo run -p mendicant-agent -- vuln-check

# Show the exact payload that would be sent, then stop.
cargo run -p mendicant-agent -- vuln-check --dry-run

# Explicit opt-in: query osv.dev. Only this path opens a socket.
cargo run -p mendicant-agent -- vuln-check --online --cache-dir ~/.cache/mendicant-bias
```

Every finding carries one of four states — `affected`, `not_affected`,
`no_known_match`, `unknown` — plus a `stale` flag, a reason code and a rationale.
An empty source answer is never reported as `not_affected`, an unmapped
distribution is never reported as anything but `unknown`, and offline without a
cached answer says so instead of pretending the system is clean.

The output contract is [vuln-report.schema.json](schemas/vuln-report.schema.json).
How the matching decides, and what is deliberately not implemented, is recorded in
[docs/PHASE_2_IMPLEMENTATION.md](docs/PHASE_2_IMPLEMENTATION.md).
