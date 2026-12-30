# Phase 2 implementation record

**Status:** implemented and tested locally, **not released**. Phase 2 is not
"done" — the acceptance criteria in `PHASE_2_EXECUTION_PLAN.md` include real
distribution coverage and an independent review, and neither exists yet.

Entry point: `mendicant-agent vuln-check` (the inventory output of the plain
agent is unchanged).

## What exists

| Component | Module | Notes |
|---|---|---|
| dpkg/rpm version ordering | `version.rs` | pure Rust, no `dpkg --compare-versions`; verified against dpkg 1.23 and rpm 4.16 |
| distribution detection | `distro.rs` | `/etc/os-release` → id, version, codename; released ecosystem allowlist |
| OSV adapter | `osv.rs` | `POST /v1/querybatch`, batches ≤ 1000, request-order mapping, per-query `next_page_token`, targeted detail fetch, retries with backoff, visible 400/429/5xx |
| KEV adapter | `kev.rs` | import, `count == len(entries)`, CVE format, duplicate detection, catalogue version/date kept |
| cache | `cache.rs` | atomic writes, manifest with SHA-256, corruption detection, bounded size, freshness |
| verdicts | `vulncheck.rs` | `affected`, `not_affected`, `no_known_match`, `unknown` + `stale` flag |
| orchestration | `pipeline.rs` | offline default, online opt-in, dry-run payload preview |
| HTTPS | `http.rs` | ureq + rustls, 10 s connect / 30 s total, 64 MiB response cap |

## Decisions that were made while implementing

**OSV ecosystem names carry the release.** The live API returned
`"ecosystem": "Debian:12"` and `"Ubuntu:24.04:LTS"`, not `"Debian"`. The
allowlist stores the exact strings; the comparator keys off the prefix. Found by
running against the real API, not by reading documentation.

**Ranges beat the `versions` list.** The first implementation checked
`affected[].versions` first and produced 126 `affected` verdicts for three
packages, including versions a range already considered fixed. Ranges are now
authoritative and the version list is only a fallback when no range exists.

**Offline without a cache is `unknown`, not `no_known_match`.** Silence is not
an answer: a package with no cached query result is reported as unknown with
`no_cached_advisory_index`.

## Test status (T-01 … T-16)

| ID | Covered by | Status |
|---|---|---|
| T-01 | `version::tests::dpkg_*` (epoch, `~`, `+`, revisions, numeric runs) | pass, cross-checked with `dpkg --compare-versions` |
| T-02 | `version::tests::rpm_*` (epoch, `~`, `^`, numeric vs alpha) | pass, cross-checked with `rpm.vercmp` |
| T-03 | `vulncheck::tests::version_inside_range_is_affected` | pass |
| T-04 | `vulncheck::tests::version_past_the_fix_is_not_affected` | pass |
| T-05 | `vulncheck::tests::other_package_is_unknown_not_safe` | pass |
| T-06 | `distro::tests::unknown_distribution_stays_unknown`, `pipeline::tests::unmapped_distribution_marks_everything_unknown` | pass |
| T-07 | `vulncheck::tests::unparseable_versions_yield_unknown` | pass |
| T-08 | `tests/fixtures/vuln-report-basic.json` + schema validation | pass |
| T-09 | `kev::tests::finds_member_and_returns_entry`, `pipeline::tests::kev_marks_known_exploitation_only` | pass |
| T-10 | `kev::tests::absent_cve_yields_no_signal` | pass |
| T-11 | `pipeline::tests::offline_without_cache_is_unknown_and_never_calls_out` | pass |
| T-12 | `cache::tests::detects_digest_mismatch` | pass |
| T-13 | `cache::tests::refuses_oversized_records` | pass |
| T-14 | `pipeline::tests::online_roundtrip_then_offline_rerun_is_identical` | pass |
| T-15 | `scripts/validate_schemas.py` negative tests (unknown state, missing reason) | pass |
| T-16 | `vulncheck::tests::package_name_matching_is_case_sensitive` | pass |

Additional tests beyond the specification: batch splitting at 1000, pagination,
404/429/500 handling, retry budget, mismatched result counts, withdrawn
advisories, `last_affected` inclusivity, multiple ranges, stale flag, dry-run
silence.

## Live verification

Run against `api.osv.dev` with a small Debian 12 status database:

```
3 packages, 126 advisories, 126 affected, 1 without match
```

Spot-checked: `curl 7.88.1-10+deb12u5` is reported affected by
`DEBIAN-CVE-2024-11053` with `fixed: 7.88.1-10+deb12u10` — correct, the installed
version predates the fix. The KEV catalogue was fetched and its version and
release date appear in the report.

## Privacy behaviour

- Default mode is offline: no socket is opened (`pipeline::tests::
  offline_without_cache_is_unknown_and_never_calls_out` asserts zero requests).
- `--online` is required for any transmission; `--dry-run` prints the exact
  payload (package, version, ecosystem) and sends nothing.
- Package data is never written to the normal log; the human summary contains
  counts only.
- The cache holds advisory data and query indexes, not inventories.

## Not implemented / open

- No bulk OSV export ingestion; only the query API.
- No Ubuntu binary-to-source resolution (deliberately: the experimental endpoint
  is not allowed to become a production dependency without tests).
- RPM ecosystems are not on the allowlist — the evidence for Rocky/Alma namings
  has not been produced, so those hosts stay `unknown`.
- No signature; findings carry provenance and digests only.
- Live API tests are not part of CI (no network dependency in the pipeline).
