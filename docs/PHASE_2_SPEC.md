# Phase 2 — Specification: local vulnerability matching with OSV and CISA KEV

**Status:** specification only, nothing implemented. Implementation requires explicit owner approval.
**Precondition (Phase 1 exit gate):** green CI, real Debian/Ubuntu and RPM-based host runs, independent review.

---

## 1. Goal and boundaries

The agent determines which **installed** packages on the local host are affected by **known** vulnerabilities and emits findings conforming to the existing `finding.schema.json`.

Boundaries that do not change:

- read-only: no installation, no update, no configuration change;
- no scanning of foreign systems;
- no shell invocation; fixed absolute programs or pure Rust logic only;
- no network access without an explicit, locally visible opt-in;
- no recommendation without provenance and a confidence statement;
- **no `affected` verdict when the mapping is uncertain** — the result is `unknown`.

Out of scope for Phase 2: remediation, enrolment, community exchange, LLM features.

---

## 2. Data sources

| Source | Endpoint / artefact | Purpose | Cadence |
|---|---|---|---|
| OSV bulk export | `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip` | complete advisories, usable offline | daily |
| OSV API | `POST https://api.osv.dev/v1/querybatch` | targeted lookup | opt-in only |
| OSV single record | `GET https://api.osv.dev/v1/vulns/{id}` | details, `modified` timestamp | on demand |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | exploitation in the wild (prioritisation) | daily |
| Debian Security Tracker (optional, Phase 2b) | `https://security-tracker.debian.org/tracker/data/json` | per-distribution fix states | daily |

**Relevant OSV ecosystems:** `Debian`, `Ubuntu` (if exported), `Alpine`, `Rocky Linux`, `AlmaLinux`, `openSUSE`, `SUSE`, `Red Hat` — only those with an actual export and compatible package naming.

**Privacy consequence:** the bulk export is preferred. An API query transmits package names to a third party and is therefore **off by default**, enabled per run or persistently (`--allow-network` or a configuration key), with the exact payload shown beforehand.

---

## 3. Package and version mapping

### 3.1 Normalising installed packages

| Manager | Raw format | Internal model |
|---|---|---|
| dpkg | `[epoch:]upstream[-revision]` | `epoch: u64`, `upstream: String`, `revision: Option<String>` |
| rpm | `[epoch:]version-release` | `epoch: u64`, `version: String`, `release: Option<String>` |

Rules: a missing epoch is 0; `~` sorts before everything (dpkg and rpm); `+`, `.`, `:`, letters and leading zeros are compared according to each manager's rules. The comparison is **implemented in Rust** (`dpkg_version_cmp`, `rpmvercmp`) and tested against reference fixtures — no call to `dpkg --compare-versions`.

### 3.2 Package → advisory mapping

1. Determine the host ecosystem from the package manager: `dpkg` → `Debian` plus distribution ID from `/etc/os-release` (e.g. `ubuntu` → `Ubuntu`), `rpm` → distribution family from `/etc/os-release` (`rhel`, `centos`, `rocky`, `almalinux`, `fedora`, `opensuse*`).
2. Name comparison is exact and case-sensitive. No fuzzy matching, no `provides` resolution in Phase 2.
3. Compare the installed version against the advisory's `affected` ranges.
4. Result:
   - `affected` — name matches exactly **and** the version lies inside an affected range;
   - `not_affected` — name matches exactly **and** the version is verifiably outside every range, including fixed versions;
   - `unknown` — everything else (name variant, uncertain distribution mapping, unresolvable range, missing version).

`unknown` is a valid, expected result and must never be rounded up to `affected`.

### 3.3 Distribution mapping

Debian and Ubuntu advisories carry distribution-specific fix states. If the host distribution cannot be mapped unambiguously, the result stays `unknown` with `confidence.level = low` and a rationale naming the missing mapping.

---

## 4. Normalisation into the finding schema

| `finding.schema.json` field | Source |
|---|---|
| `finding_id` | `OSV:<id>` or `CVE:<cve>` — deterministic, never random |
| `sources[]` | `source_id`, `url`, `publisher`, `observed_at`, `content_digest` (SHA-256 of the raw record) |
| `identifiers[]` | `CVE`, `OSV`, `GHSA` from `aliases` |
| `affected_products[]` | `ecosystem`, `name`, `affected_versions` (range strings), `fixed_versions` |
| `applicability` | result of 3.2 |
| `confidence` | `level`/`score`/`rationale` per the rules in section 5 |
| `prioritization_signals[]` | `known_exploitation` (KEV), `cvss` (if present), `vendor_severity` |
| `recommendation` | only `manual_guidance` or `package_update_recommendation`, always `requires_operator_approval: true` |
| `valid_until` | `observed_at` + TTL (default 7 days; KEV-linked findings 2 days) |
| `status` | `draft` until a review promotes it |

Deterministic identifiers are mandatory so that the same fact keeps the same id across runs.

---

## 5. Handling uncertain mappings

| Situation | `applicability` | `confidence` |
|---|---|---|
| Name and version exactly inside a range | `affected` | high (0.9) if the distribution maps exactly |
| Name exact, version outside | `not_affected` | high |
| Distribution mapping uncertain | `unknown` | low (0.2–0.4) |
| Version unparseable | `unknown` | low |
| CVE without version data | `unknown` | low |
| Name variant (`libfoo` vs `foo`) | `unknown` | low, with a note |

Every assessment carries a `rationale` that is understandable without reading the code. A finding without a source is invalid (the schema enforces `minItems: 1`).

---

## 6. Offline behaviour and cache

- Default mode is **offline**: the agent works from a local snapshot. If none exists it reports `unknown` with a note — never `not_affected`.
- Snapshot location: `${XDG_CACHE_HOME:-~/.cache}/mendicant-bias/feeds/<source>/<date>/`, only when the operator explicitly enables caching (`--cache-dir` or configuration). Without that, the agent keeps writing nothing to disk.
- Integrity: SHA-256 per artefact plus a manifest with source, fetch time, size and digest. Limits: 512 MiB total cache, 60 s per download, hard abort on size overflow.
- Expired snapshots are not silently reused: `observed_at` and the TTL travel into the finding, and expired data yields `unknown` plus a warning.
- No background service and no automatic update timer in Phase 2. Refreshing is an explicit command.

## 7. Update intervals

| Source | Interval | Rationale |
|---|---|---|
| CISA KEV | 24 h | small file, high prioritisation value |
| OSV bulk export | 24 h | large, changes continuously |
| OSV API | explicit query only | privacy |

A run whose snapshot is older than twice the TTL marks every finding as stale in its `rationale` and lowers `confidence` by one level.

---

## 8. Privacy

- By default **no** package name and no host detail leaves the machine.
- Network access is opt-in, visible, and announced in plain text ("fetches X from Y, sends nothing").
- If the OSV API is enabled it transmits package name, version and ecosystem only — never hostname, kernel, IP or user. The exact payload is displayed before sending (`--dry-run`).
- The cache holds public advisory data only, no host inventories. No finding that identifies the host is produced.
- `docs/PRIVACY.md` is extended before implementation.

---

## 9. Tests with synthetic data

1. **Version comparison:** property tests against reference fixtures of dpkg and rpm semantics (epoch, `~`, `+`, `:`, letters, leading zeros). No test touches the host.
2. **Matching:** fixture pairs (inventory, advisory) with the expected `applicability` — including non-match, name variant, unparseable version, unmapped distribution.
3. **Normalisation:** golden files — OSV raw record → expected finding JSON, byte-stable.
4. **KEV enrichment:** entry present, absent, expired.
5. **Offline:** no snapshot, expired snapshot, corrupted manifest (digest mismatch), size overflow.
6. **Negative tests:** schema violations must be rejected; a finding without a source must not be producible.
7. **Determinism:** two runs over the same snapshot produce identical ids and identical output.

All fixtures are synthetic; no real host inventory enters the repository.

---

## 10. Security model (relative to the threat model)

- Feeds are **untrusted input**: strict schema validation, size limits, no path handling derived from feed content, no interpolation into commands.
- Provenance: hash pinning in the manifest; signature verification (Cosign/Sigstore) is Phase 3, prepared here only through `content_digest`.
- Prompt injection is irrelevant in Phase 2 (no LLM component) but is not made possible: no free-text from advisories enters recommendations without a source reference.
- A compromised feed can produce wrong findings but cannot trigger an action: `requires_operator_approval` stays enforced.

---

## 11. Delivery outline

| Step | Content | Size |
|---|---|---|
| 2.1 | dpkg/rpm version comparison + property tests | small |
| 2.2 | OSV export parser, manifest, opt-in cache | medium |
| 2.3 | matching engine and `applicability` logic | medium |
| 2.4 | KEV enrichment, TTL, prioritisation signals | small |
| 2.5 | finding emission, schema extension if required | small |
| 2.6 | offline and error paths + fixtures | medium |
| 2.7 | documentation: PRIVACY, README, RELEASE_STATUS | small |

Each step ends with green local checks and its own commit; no step weakens the read-only property of the agent.

---

## 12. Open decisions (must be answered before implementation)

1. Does the agent keep writing **nothing** to disk (no cache, feeds via `--stdin` only), or is an opt-in cache acceptable?
2. Which distributions are mandatory for Phase 2 (Debian 12, Ubuntu 24.04, Rocky 9 …)? This defines the test matrix.
3. May the OSV API be used at all, or bulk exports only?
4. Are findings signed (Phase 3) or unsigned with a digest for now?
