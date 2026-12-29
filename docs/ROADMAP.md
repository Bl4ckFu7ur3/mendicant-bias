# Roadmap — Mendicant Bias

The roadmap is milestone-based. Dates should be committed only after maintainers and available engineering capacity are known.

## Phase 0 — Project foundation

**Deliverables**
- Confirm project name as a working name and complete trademark/naming review before commercial branding.
- Publish concept, architecture, threat model, contribution rules, and security contact.
- Establish code ownership, protected branches, CI, and release policy.

**Exit criteria**
- Clean repository build in CI.
- No credentials or personal endpoint data in sample fixtures.
- Initial threat model reviewed by at least one independent security reviewer.

## Phase 1 — Linux read-only prototype

**Implementation status: local toolchain work is complete — format, test, clippy and release build pass with stable Rust 1.101.0, `Cargo.lock` is committed, and a controlled Linux behaviour matrix passes on an Arch-based host. Not yet done: execution on a real Debian/Ubuntu and a real RPM-based host, and an independent review.**

**Deliverables**
- [x] Rust CLI agent that does not require root.
- [x] OS release, kernel release, and architecture metadata.
- [x] Read-only package inventory adapters for dpkg and RPM.
- [x] Bounded package output and JSON schema for host inventory.
- [x] Unit tests for JSON escaping, dpkg filtering, and RPM package limits.
- [x] Compile, format, test, and lint with stable Rust locally and in GitHub CI.
- [ ] Exercise on supported Debian/Ubuntu and RPM-based distributions.
- [ ] Review sample inventory output for privacy before any network feature is added.

**Exit criteria**
- CI passes formatting, tests, and Clippy with warnings denied.
- Tests on supported distro versions.
- Explicit collection allowlist and user-visible output preview.
- No network calls and no host modifications in the prototype.

## Phase 2 — Vulnerability matching

**Specification: [PHASE_2_SPEC.md](PHASE_2_SPEC.md). Nothing in this phase is implemented and it is not approved to start.**

**Deliverables**
- OSV ingestion/query adapter.
- CISA KEV enrichment adapter.
- Package URL / ecosystem normalization where available.
- Local cache, feed freshness, source references, match confidence.

**Exit criteria**
- Fixture-based match tests, including non-match and ambiguous cases.
- No silent match when package identity/version is uncertain.
- Findings link to source records and show when data was last refreshed.

## Phase 3 — Community exchange alpha

**Deliverables**
- Minimal API and user/device enrollment.
- Finding schema and versioned record store.
- Consent-driven submission and download.
- Signature verification, audit log, revocation endpoint.

**Exit criteria**
- Tenant isolation tests pass.
- Endpoint rejects invalid, expired, unsigned, or revoked bundles.
- Offline local cache remains usable.

## Phase 4 — Defensive validation workers

**Deliverables**
- Disposable worker templates.
- Narrow job types for benign configuration and detection-rule validation.
- Immutable inputs, resource caps, no-egress default, structured attestation.
- Independent reviewer workflow.

**Exit criteria**
- Escape/containment review by a security specialist.
- Reproducible validation output on pinned fixtures.
- AI-generated plans cannot expand their own permissions or execute arbitrary tools.

## Phase 5 — Staged remediation (opt-in)

**Deliverables**
- Typed action catalogue for a very small set of reversible operations.
- Local approval UI/CLI, preflight checks, backup/snapshot where possible.
- Post-change health check and rollback path.

**Exit criteria**
- Dedicated safety review and documented failure modes.
- No default-on automatic remediation.
- Operators can disable all remediation centrally and locally.

## Phase 6 — Platform expansion and integrations

- Windows using documented telemetry APIs.
- Desktop UI after core workflows stabilize.
- Android using public APIs and ordinary app sandbox constraints.
- Optional Wazuh, MISP, OpenCTI, and Tetragon integrations.

## Deferred until justified

- Public donated-compute pool.
- Autonomous multi-agent orchestration at scale.
- Kernel drivers or custom eBPF programs.
- Fully automatic patching.
- Commercial subscription tiers and managed hosting.
