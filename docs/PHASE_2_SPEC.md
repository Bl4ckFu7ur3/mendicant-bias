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

**OSV ecosystems under consideration:** `Debian`, `Ubuntu`, `Alpine`, `Rocky Linux`, `AlmaLinux`, `openSUSE`, `SUSE`, `Red Hat`. This list is a candidate list, not a promise: only ecosystems explicitly released in the versioned allowlist (see `docs/PHASE_2_DECISIONS.md`, decision 2) may ever produce an `affected` or `not_affected` verdict. Everything else yields `unknown` with a reason code.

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
4. Result — five distinct states, see section 5 for the decision rules:
   - `affected` — name matches exactly **and** the version lies inside an affected range;
   - `not_affected` — name matches exactly **and** the version is verifiably outside every range, including fixed versions;
   - `no_known_match` — no advisory matched at all; this is **not** a safety guarantee;
   - `unknown` — everything else (name variant, ecosystem mapping uncertain, unparseable version, missing data);
   - `stale` — a freshness flag that can accompany any of the above when the data used is older than the configured limit.

`unknown` and `no_known_match` are valid, expected results and must never be rounded up to `affected`, nor may an empty API result be reported as `not_affected`.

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
| `valid_until` | `observed_at` + TTL (default 7 days, KEV-linked findings 2 days; the value is configurable) |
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

## 9. Test plan with synthetic data

Every case runs without network and without touching the host. Fixtures live in
`tests/fixtures/phase2/` and are synthetic.

| ID | Area | Input | Expected result |
|---|---|---|---|
| T-01 | dpkg version order | `1:1.0-1` vs `1.0-1`, `1.0~rc1` vs `1.0`, `1.0+deb1` vs `1.0`, `1.0-1` vs `1.0-1+b1` | epoch wins; `~` sorts before the empty string; `+` sorts after; `+b1` revision sorts after `-1` |
| T-02 | rpm version order | `2:1.0-1` vs `1:2.0-1`, `1.0-1.el9` vs `1.0-1.el9_1`, `1.0~rc1` vs `1.0` | numeric segments compared numerically, `~` first, longer release wins when the prefix is equal |
| T-03 | match inside a range | installed `bash 5.2.15-2+b2`, advisory `affected < 5.2.15-3` | `affected`, confidence high |
| T-04 | version past the fix | installed `bash 5.2.15-4`, same advisory | `not_affected` |
| T-05 | name variant | installed `libfoo`, advisory names `foo` | `unknown`, low confidence, rationale names the mismatch |
| T-06 | unmappable distribution | `rpm` host whose `/etc/os-release` ID is unknown | `unknown`, low confidence |
| T-07 | unparseable version | installed version `not-a-version` | `unknown`, low confidence, no crash |
| T-08 | normalisation | OSV record with ranges, aliases, severity | golden file `finding-<id>.json`, byte-stable |
| T-09 | KEV enrichment | KEV contains the CVE | `prioritization_signals[].known_exploitation = true` |
| T-10 | KEV entry expired or absent | CVE not in KEV | no exploitation signal, `unknown` is not implied |
| T-11 | offline, no snapshot | empty cache directory | `unknown` plus warning; never `not_affected` |
| T-12 | corrupted manifest | digest mismatch | abort with non-zero exit, no findings written |
| T-13 | size overflow | archive larger than the configured limit | abort with non-zero exit |
| T-14 | determinism | same snapshot, two runs | identical ids and identical JSON |
| T-15 | schema violation | finding without `sources` | rejected by the validator |
| T-16 | case sensitivity | installed `Bash`, advisory `bash` | `unknown` |

Property tests (T-01, T-02) use a generated corpus and compare against an
independent reference implementation of the documented ordering rules, not
against the same code path.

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

## 12. OSV interface contract

Bulk export (preferred):

- `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`
- one ZIP per ecosystem, one JSON record per advisory, no authentication
- record fields used: `id`, `modified`, `published`, `withdrawn`, `aliases`,
  `affected[].package.{ecosystem,name}`, `affected[].ranges[].{type,events}`,
  `affected[].versions[]`, `severity[]`, `references[]`
- the archive is untrusted input: schema check, size cap, no path use from
  record content

Targeted query (opt-in only):

- `POST https://api.osv.dev/v1/querybatch`
- request `{"queries":[{"package":{"name":"<name>","ecosystem":"crates.io|Debian|…"},"version":"<version>"}]}`
- at most 1,000 queries per request; responses come back in request order
- response entries carry only `id` and `modified`; full records need
  `GET https://api.osv.dev/v1/vulns/{id}`
- each result entry may carry `next_page_token`; it must be followed per query
  until the token is empty, and the paginated pages must be attributed to the
  original inventory index
- `200` with an empty `results` entry means "no match", not an error
- `400` invalid request, `429` rate limited, `5xx` server error — all three
  must be surfaced as an explicit error with no findings emitted
- no credentials are used; a descriptive `User-Agent` is sent
- the payload must be shown before sending (`--dry-run`) because it contains
  local package names

CISA KEV:

- single JSON document with `vulnerabilities[]`; fields used: `cveID`,
  `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`,
  `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`
- enrichment only: KEV never creates a finding on its own, it raises priority
  on an existing CVE match

## 13. Stale, superseded and revoked information

| Situation | Handling |
|---|---|
| Snapshot older than the TTL | finding stays valid but `rationale` marks it stale; confidence drops one level |
| Snapshot older than twice the TTL | matching refuses to run; result is `unknown` with the snapshot date |
| Advisory `modified` newer than the snapshot | affected findings are re-checked on the next refresh and marked stale until then |
| Advisory `withdrawn` set | existing finding is withdrawn, `status = withdrawn`, no recommendation is emitted |
| CVE disappears from KEV | `known_exploitation` is removed on the next refresh; priority is recalculated, the finding is not deleted |
| Fix version removed from the advisory | the previous `not_affected` verdict is no longer trusted; it reverts to `unknown` |
| Local finding references a source that no longer exists | finding becomes `unknown` and is reported as unverifiable |

Revocation is planned as a signed list in Phase 3. Until then, every finding
carries `observed_at`, `content_digest` and `valid_until`, so a stale or
withdrawn record can be identified without trusting the local cache.

## 14. Open decisions — status after the 2026-12-30 decision record

The four questions below were put against `docs/PHASE_2_DECISIONS.md`. Three are
decided; one stays open because it depends on real distribution test evidence.

| # | Question | Status | Resolution |
|---|---|---|---|
| 1 | No writes to disk, or an opt-in cache? | **decided** | A bounded local cache is part of Phase 2. It is written atomically, carries a manifest with source, fetch time and hash, and is the only way `not_affected` can ever be produced from local data. See decision 4. |
| 2 | Which distributions are mandatory? | **open** | The release criterion is a versioned allowlist, not a fixed distro list. Which entries the allowlist may contain depends on the native distribution tests (task B of the work order). Until those exist, the allowlist stays empty and every verdict is `unknown`. |
| 3 | May the OSV API be used, or bulk exports only? | **decided** | The API may be used, but only as an explicit opt-in (`--online`), with a payload preview before the first send. The default path is local/cache-based. See decision 6. |
| 4 | Signed findings now or later? | **decided** | No self-built signing in Phase 2. Findings carry provenance, source ids, timestamps and content digests for reproducibility. Signed protection bundles belong to a later phase with separate key management. See decision 7. |

### Divergences found and resolved

| Topic | This specification said | Decision record says | Resolution |
|---|---|---|---|
| Result states | `affected` / `not_affected` / `unknown` | five states including `no_known_match` and `stale` | specification extended in sections 3.2 and 5 |
| Ecosystem list | eight named ecosystems | only a released allowlist may decide | list demoted to candidates; allowlist is authoritative |
| TTL | fixed 7 days | configurable | default 7 days, configurable |
| Pagination | not mentioned | `next_page_token` must be followed per batch result | added to the OSV contract in section 12 |
| KEV role | prioritisation signal | same, and explicitly not a package matcher | no conflict; wording aligned in section 12 |

Nothing in this list was resolved by silently overwriting an earlier decision:
the specification keeps its test plan T-01…T-16, and the decision record keeps
its authority over the open questions.
