//! Phase 2 pipeline: inventory → ecosystem → advisories → verdicts.
//!
//! Two modes, deliberately separated:
//!
//! * **offline** (default): nothing leaves the machine. Advisories and the KEV
//!   catalogue come from the local cache. Missing data yields `unknown`.
//! * **online** (explicit `--online`): queries osv.dev. The payload that will be
//!   sent is shown before the first request (`--dry-run` prints it and stops).
//!
//! Package names and versions are never written to the normal log; only counts
//! and reason codes are.

use crate::cache::{Cache, DEFAULT_MAX_AGE_SECONDS};
use crate::distro::{self, OsRelease};
use crate::kev::KevCatalog;
use crate::osv::{HttpTransport, OsvClient, PackageKey, Query, Vulnerability};
use crate::vulncheck::{Applicability, Finding, MappingIssueReport, Summary, VulnReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";
pub const OSV_BASE_URL: &str = "https://api.osv.dev";
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// A package as reported by the inventory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageRef {
    pub name: String,
    pub version: String,
    pub architecture: String,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Contact osv.dev. Off by default.
    pub online: bool,
    /// Print the payload that would be sent and stop before sending anything.
    pub dry_run: bool,
    /// Data older than this is reported as stale.
    pub max_age_seconds: u64,
    /// Skip advisories already cached; only fetch what is missing.
    pub refresh: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            online: false,
            dry_run: false,
            max_age_seconds: DEFAULT_MAX_AGE_SECONDS,
            refresh: false,
        }
    }
}

/// What would be transmitted, for the operator to inspect.
#[derive(Debug, Clone, Serialize)]
pub struct PayloadPreview {
    pub endpoint: String,
    pub queries: Vec<QueryPreview>,
    pub kev_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryPreview {
    pub package: String,
    pub version: String,
    pub ecosystem: String,
}

/// Result of a pipeline run.
pub struct Outcome {
    pub report: VulnReport,
    /// Set when `dry_run` was requested and nothing was sent.
    pub preview: Option<PayloadPreview>,
}

/// Carry the collector's own status into the report.
///
/// Without this, a failing `dpkg-query` (unreadable `/var/lib/dpkg`) produced an
/// empty report with exit code 0 — indistinguishable from "everything checked,
/// nothing found". Any verdict derived from an unusable inventory is lifted to
/// `unknown` and the reason names the inventory, not the advisory source.
pub fn apply_inventory_status(report: &mut VulnReport, warning: Option<&str>, truncated: bool) {
    report.inventory_truncated = truncated;
    let Some(warning) = warning else { return };
    report.inventory_warning = Some(warning.to_string());
    for finding in &mut report.findings {
        finding.applicability = Applicability::Unknown;
        finding.reason = "inventory_unavailable".to_string();
        finding.confidence = 0.0;
        finding.rationale = format!("the package inventory itself reported a problem: {warning}");
    }
    report.summary = Summary {
        packages_checked: report.summary.packages_checked,
        advisories_considered: report.summary.advisories_considered,
        affected: 0,
        not_affected: 0,
        no_known_match: 0,
        unknown: report.findings.len(),
        stale: report.summary.stale,
    };
}

/// Build the query list for a package set.
pub fn build_queries(packages: &[PackageRef], ecosystem: &str) -> Vec<Query> {
    packages
        .iter()
        .map(|package| Query {
            package: PackageKey {
                name: package.name.clone(),
                ecosystem: ecosystem.to_string(),
            },
            version: package.version.clone(),
            page_token: None,
        })
        .collect()
}

pub fn preview(queries: &[Query], packages: &[PackageRef]) -> PayloadPreview {
    PayloadPreview {
        endpoint: format!("{OSV_BASE_URL}/v1/querybatch"),
        queries: queries
            .iter()
            .zip(packages)
            .map(|(query, package)| QueryPreview {
                package: query.package.name.clone(),
                version: package.version.clone(),
                ecosystem: query.package.ecosystem.clone(),
            })
            .collect(),
        kev_url: KEV_URL.to_string(),
    }
}

/// Run the check.
#[allow(clippy::too_many_arguments)]
pub fn run<T: HttpTransport>(
    cache: &Cache,
    client: &OsvClient<T>,
    packages: &[PackageRef],
    release: &OsRelease,
    package_manager: &str,
    options: &Options,
    now: u64,
) -> Outcome {
    let distribution = release
        .id
        .as_deref()
        .map(|id| match release.version_id.as_deref() {
            Some(version) => format!("{id} {version}"),
            None => id.to_string(),
        });

    let ecosystem = match distro::ecosystem_for(release, package_manager) {
        Ok(ecosystem) => ecosystem,
        Err(issue) => {
            // No ecosystem means no matching. Every package is explicitly
            // unknown, with the mapping reason attached.
            let findings = packages
                .iter()
                .map(|package| Finding {
                    finding_id: format!("MAPPING:{}", package.name),
                    package: package.name.clone(),
                    installed_version: package.version.clone(),
                    architecture: package.architecture.clone(),
                    ecosystem: "-".to_string(),
                    applicability: Applicability::Unknown,
                    reason: issue.code().to_string(),
                    osv_id: None,
                    aliases: Vec::new(),
                    fixed_versions: Vec::new(),
                    known_exploitation: false,
                    kev_due_date: None,
                    kev_vendor_product: None,
                    kev_known_ransomware: false,
                    stale: false,
                    data_age_seconds: 0,
                    confidence: 0.0,
                    source: "none".to_string(),
                    rationale: issue.describe(),
                })
                .collect::<Vec<_>>();
            return Outcome {
                report: VulnReport {
                    schema_version: REPORT_SCHEMA_VERSION.to_string(),
                    generated_at_unix: now,
                    mode: mode_label(options),
                    inventory_warning: None,
                    inventory_truncated: false,
                    distribution,
                    ecosystem: None,
                    mapping_issue: Some(MappingIssueReport::from(&issue)),
                    kev_catalog_version: None,
                    kev_catalog_released_at: None,
                    kev_stale: false,
                    summary: summarize(&findings, packages.len(), 0),
                    findings,
                },
                preview: None,
            };
        }
    };

    let queries = build_queries(packages, ecosystem);
    if options.dry_run {
        return Outcome {
            report: empty_report(options, distribution, ecosystem, packages.len(), now),
            preview: Some(preview(&queries, packages)),
        };
    }

    // 1. which advisories exist for each package
    let mut ids_by_package: Vec<Vec<String>> = vec![Vec::new(); packages.len()];
    let mut source_labels: Vec<String> = vec!["cache".to_string(); packages.len()];
    // Whether a source actually answered for this package. Offline without a
    // cached index means "we never asked", which must not look like
    // "no advisory exists".
    let mut answered: Vec<bool> = vec![false; packages.len()];
    // True when a cached query index was too old to be trusted.
    let mut stale_index = false;

    if options.online {
        // with --refresh the cached index is ignored as well: the batch result is
        // authoritative for this run and overwrites the stored index
        match client.query_batch(&queries) {
            Ok(results) => {
                for (index, refs) in results.iter().enumerate() {
                    let ids: Vec<String> = refs.iter().map(|entry| entry.id.clone()).collect();
                    if let Ok(body) = serde_json::to_string(&ids) {
                        let _ = cache.store_record(
                            "index",
                            &format!(
                                "{}::{}::{}",
                                queries[index].package.ecosystem,
                                queries[index].package.name,
                                queries[index].version
                            ),
                            None,
                            &body,
                            now,
                        );
                    }
                    ids_by_package[index] = ids;
                    source_labels[index] = "osv-api".to_string();
                    answered[index] = true;
                }
            }
            Err(error) => {
                // A failed batch is not an empty result: everything is unknown.
                let findings = packages
                    .iter()
                    .map(|package| Finding {
                        finding_id: format!("SOURCEFAIL:{}", package.name),
                        package: package.name.clone(),
                        installed_version: package.version.clone(),
                        architecture: package.architecture.clone(),
                        ecosystem: ecosystem.to_string(),
                        applicability: Applicability::Unknown,
                        reason: "osv_query_failed".to_string(),
                        osv_id: None,
                        aliases: Vec::new(),
                        fixed_versions: Vec::new(),
                        known_exploitation: false,
                        kev_due_date: None,
                        kev_vendor_product: None,
                        kev_known_ransomware: false,
                        stale: false,
                        data_age_seconds: 0,
                        confidence: 0.0,
                        source: "osv-api".to_string(),
                        rationale: format!("the OSV query failed: {error}"),
                    })
                    .collect::<Vec<_>>();
                return Outcome {
                    report: VulnReport {
                        schema_version: REPORT_SCHEMA_VERSION.to_string(),
                        generated_at_unix: now,
                        mode: mode_label(options),
                        inventory_warning: None,
                        inventory_truncated: false,
                        distribution,
                        ecosystem: Some(ecosystem.to_string()),
                        mapping_issue: None,
                        kev_catalog_version: None,
                        kev_catalog_released_at: None,
                        kev_stale: false,
                        summary: summarize(&findings, packages.len(), 0),
                        findings,
                    },
                    preview: None,
                };
            }
        }
    } else {
        for (index, query) in queries.iter().enumerate() {
            let key = format!(
                "{}::{}::{}",
                query.package.ecosystem, query.package.name, query.version
            );
            if let Ok(Some((body, manifest))) = cache.load_latest("index", &key) {
                // A stale index is not an answer: reporting "no known match"
                // from a months-old query result would be a silent safety claim.
                if manifest.is_stale(now, options.max_age_seconds) {
                    stale_index = true;
                    continue;
                }
                if let Ok(ids) = serde_json::from_str::<Vec<String>>(&body) {
                    ids_by_package[index] = ids;
                    answered[index] = true;
                }
            }
        }
    }

    // 2. full records, from cache or - when online - from the API
    let mut records: BTreeMap<String, (Vulnerability, bool, u64)> = BTreeMap::new();
    for ids in &ids_by_package {
        for id in ids {
            if records.contains_key(id) {
                continue;
            }
            let key = id.to_string();
            // --refresh forces a fetch even when a cached record exists
            let cached = if options.refresh {
                None
            } else {
                cache.load_latest("osv", &key).ok().flatten()
            };
            let (body, stale, age) = match cached {
                Some((body, manifest)) => {
                    let age = manifest.age_seconds(now);
                    (
                        Some(body),
                        manifest.is_stale(now, options.max_age_seconds),
                        age,
                    )
                }
                None => (None, false, 0),
            };
            let record = match body {
                Some(body) => serde_json::from_str::<Vulnerability>(&body).ok(),
                None if options.online => {
                    client
                        .fetch_vulnerability(id)
                        .ok()
                        .inspect(|vulnerability| {
                            if let Ok(body) = serde_json::to_string(vulnerability) {
                                let _ = cache.store_vulnerability(
                                    id,
                                    &format!("{OSV_BASE_URL}/v1/vulns/{id}"),
                                    &body,
                                    now,
                                );
                            }
                        })
                }
                None => None,
            };
            if let Some(record) = record {
                records.insert(id.clone(), (record, stale, age));
            }
        }
    }

    // 3. KEV catalogue
    let kev = load_kev(cache, client, options, now);

    // 4. verdicts
    let mut findings = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        let ids = &ids_by_package[index];
        if ids.is_empty() {
            // Offline without a cached answer is ignorance, not a clean result.
            if !answered[index] && stale_index {
                findings.push(Finding {
                    finding_id: format!("STALEINDEX:{}", package.name),
                    package: package.name.clone(),
                    installed_version: package.version.clone(),
                    architecture: package.architecture.clone(),
                    ecosystem: ecosystem.to_string(),
                    applicability: Applicability::Unknown,
                    reason: "cached_index_stale".to_string(),
                    osv_id: None,
                    aliases: Vec::new(),
                    fixed_versions: Vec::new(),
                    known_exploitation: false,
                    kev_due_date: None,
                    kev_vendor_product: None,
                    kev_known_ransomware: false,
                    stale: true,
                    data_age_seconds: 0,
                    confidence: 0.0,
                    source: "cache".to_string(),
                    rationale: "the cached query index is older than the freshness limit; run --online to refresh".to_string(),
                });
                continue;
            }
            if !answered[index] {
                findings.push(Finding {
                    finding_id: format!("UNKNOWN:{}", package.name),
                    package: package.name.clone(),
                    installed_version: package.version.clone(),
                    architecture: package.architecture.clone(),
                    ecosystem: ecosystem.to_string(),
                    applicability: Applicability::Unknown,
                    reason: "no_cached_advisory_index".to_string(),
                    osv_id: None,
                    aliases: Vec::new(),
                    fixed_versions: Vec::new(),
                    known_exploitation: false,
                    kev_due_date: None,
                    kev_vendor_product: None,
                    kev_known_ransomware: false,
                    stale: false,
                    data_age_seconds: 0,
                    confidence: 0.0,
                    source: "cache".to_string(),
                    rationale: "no cached answer exists for this package; run once with --online to populate the cache".to_string(),
                });
                continue;
            }
            findings.push(Finding {
                finding_id: format!("NOMATCH:{}", package.name),
                package: package.name.clone(),
                installed_version: package.version.clone(),
                architecture: package.architecture.clone(),
                ecosystem: ecosystem.to_string(),
                applicability: Applicability::NoKnownMatch,
                reason: "no_advisory_returned".to_string(),
                osv_id: None,
                aliases: Vec::new(),
                fixed_versions: Vec::new(),
                known_exploitation: false,
                kev_due_date: None,
                kev_vendor_product: None,
                kev_known_ransomware: false,
                stale: false,
                data_age_seconds: 0,
                confidence: 0.0,
                source: source_labels[index].clone(),
                rationale: "the advisory source returned no entry for this package and version; this is not a safety statement".to_string(),
            });
            continue;
        }

        for id in ids {
            let Some((record, stale, age)) = records.get(id) else {
                findings.push(Finding {
                    finding_id: format!("UNCACHED:{id}"),
                    package: package.name.clone(),
                    installed_version: package.version.clone(),
                    architecture: package.architecture.clone(),
                    ecosystem: ecosystem.to_string(),
                    applicability: Applicability::Unknown,
                    reason: "advisory_not_available".to_string(),
                    osv_id: Some(id.clone()),
                    aliases: Vec::new(),
                    fixed_versions: Vec::new(),
                    known_exploitation: false,
                    kev_due_date: None,
                    kev_vendor_product: None,
                    kev_known_ransomware: false,
                    stale: true,
                    data_age_seconds: 0,
                    confidence: 0.0,
                    source: "cache".to_string(),
                    rationale: if options.online {
                        "the advisory record could not be fetched from the source".to_string()
                    } else {
                        "the advisory record is not cached and online mode is off".to_string()
                    },
                });
                continue;
            };

            let (applicability, reason, fixed_versions) =
                crate::vulncheck::evaluate(&package.name, &package.version, ecosystem, record);
            let kev_entry = kev
                .as_ref()
                .and_then(|(catalog, _)| catalog.exploitation_signal(&record.aliases));
            let mut aliases = record.aliases.clone();
            aliases.push(record.id.clone());
            aliases.sort();
            aliases.dedup();

            let confidence = match applicability {
                Applicability::Affected => 0.9,
                Applicability::NotAffected => 0.85,
                Applicability::NoKnownMatch => 0.0,
                Applicability::Unknown => 0.3,
            } * if *stale { 0.7 } else { 1.0 };

            findings.push(Finding {
                finding_id: format!("OSV:{}", record.id),
                package: package.name.clone(),
                installed_version: package.version.clone(),
                architecture: package.architecture.clone(),
                ecosystem: ecosystem.to_string(),
                applicability,
                reason: reason.clone(),
                osv_id: Some(record.id.clone()),
                aliases,
                fixed_versions,
                known_exploitation: kev_entry.is_some(),
                kev_due_date: kev_entry.and_then(|entry| entry.due_date.clone()),
                kev_vendor_product: kev_entry.map(vendor_product),
                kev_known_ransomware: kev_entry
                    .map(|entry| entry.known_ransomware_campaign_use.as_deref() == Some("Known"))
                    .unwrap_or(false),
                stale: *stale,
                data_age_seconds: *age,
                confidence,
                source: format!("{OSV_BASE_URL}/v1/vulns/{}", record.id),
                rationale: kev_entry
                    .and_then(|entry| entry.date_added.as_deref())
                    .map(|added| {
                        format!(
                            "{}; listed in CISA KEV since {added}",
                            rationale(appability_text(applicability), &reason, *stale)
                        )
                    })
                    .unwrap_or_else(|| rationale(appability_text(applicability), &reason, *stale)),
            });
        }
    }

    let advisories = records.len();
    Outcome {
        report: VulnReport {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            generated_at_unix: now,
            mode: mode_label(options),
            inventory_warning: None,
            inventory_truncated: false,
            distribution,
            ecosystem: Some(ecosystem.to_string()),
            mapping_issue: None,
            kev_catalog_version: kev
                .as_ref()
                .map(|(catalog, _)| catalog.catalog_version.clone())
                .unwrap_or(None),
            kev_catalog_released_at: kev
                .as_ref()
                .map(|(catalog, _)| catalog.date_released.clone())
                .unwrap_or(None),
            kev_stale: kev.as_ref().map(|(_, stale)| *stale).unwrap_or(false),
            summary: summarize(&findings, packages.len(), advisories),
            findings,
        },
        preview: None,
    }
}

fn appability_text(state: Applicability) -> &'static str {
    match state {
        Applicability::Affected => "the installed version lies in an affected range",
        Applicability::NotAffected => "the installed version lies outside every affected range",
        Applicability::NoKnownMatch => "no advisory matched",
        Applicability::Unknown => "the data does not support a verdict",
    }
}

fn rationale(state: &str, reason: &str, stale: bool) -> String {
    let mut text = format!("{state} (reason: {reason})");
    if stale {
        text.push_str("; the data is older than the freshness limit");
    }
    text
}

/// "vendor product" for a KEV entry, falling back to the CVE id.
fn vendor_product(entry: &crate::kev::KevEntry) -> String {
    match (entry.vendor_project.as_deref(), entry.product.as_deref()) {
        (Some(vendor), Some(product)) => format!("{vendor} {product}"),
        (Some(vendor), None) => vendor.to_string(),
        (None, Some(product)) => product.to_string(),
        (None, None) => entry.cve_id.clone(),
    }
}

fn mode_label(options: &Options) -> String {
    if options.online {
        "online".to_string()
    } else {
        "offline".to_string()
    }
}

fn empty_report(
    options: &Options,
    distribution: Option<String>,
    ecosystem: &str,
    packages: usize,
    now: u64,
) -> VulnReport {
    VulnReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        generated_at_unix: now,
        mode: mode_label(options),
        inventory_warning: None,
        inventory_truncated: false,
        distribution,
        ecosystem: Some(ecosystem.to_string()),
        mapping_issue: None,
        kev_catalog_version: None,
        kev_catalog_released_at: None,
        kev_stale: false,
        summary: Summary {
            packages_checked: packages,
            advisories_considered: 0,
            affected: 0,
            not_affected: 0,
            no_known_match: 0,
            unknown: packages,
            stale: 0,
        },
        findings: Vec::new(),
    }
}

fn summarize(findings: &[Finding], packages: usize, advisories: usize) -> Summary {
    let count = |state: Applicability| {
        findings
            .iter()
            .filter(|finding| finding.applicability == state)
            .count()
    };
    Summary {
        packages_checked: packages,
        advisories_considered: advisories,
        affected: count(Applicability::Affected),
        not_affected: count(Applicability::NotAffected),
        no_known_match: count(Applicability::NoKnownMatch),
        unknown: count(Applicability::Unknown),
        stale: findings.iter().filter(|finding| finding.stale).count(),
    }
}

fn load_kev<T: HttpTransport>(
    cache: &Cache,
    client: &OsvClient<T>,
    options: &Options,
    now: u64,
) -> Option<(KevCatalog, bool)> {
    if let Ok(Some((body, manifest))) = cache.load_latest("kev", "catalog") {
        if let Ok(catalog) = KevCatalog::parse(&body) {
            // The catalogue is still usable for enrichment, but the report must
            // say when it is older than the freshness limit.
            let stale = manifest.is_stale(now, options.max_age_seconds);
            return Some((catalog, stale));
        }
    }
    if !options.online {
        return None;
    }
    let body = client.transport_get(KEV_URL).ok()?;
    let catalog = KevCatalog::parse(&body).ok()?;
    let _ = cache.store_kev(KEV_URL, &body, now);
    Some((catalog, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::Cache;
    use crate::osv::{HttpTransport, OsvClient, TransportError};
    use crate::vulncheck::Applicability;
    use std::cell::RefCell;
    use std::fs;

    /// Transport that answers by URL pattern and counts calls.
    struct ScriptedTransport {
        batch: RefCell<Vec<String>>,
        detail: RefCell<Vec<String>>,
        kev: RefCell<Option<String>>,
        calls: RefCell<Vec<String>>,
    }

    impl ScriptedTransport {
        fn new(batch: Vec<&str>, detail: Vec<&str>, kev: Option<&str>) -> Self {
            Self {
                batch: RefCell::new(batch.into_iter().map(str::to_string).collect()),
                detail: RefCell::new(detail.into_iter().map(str::to_string).collect()),
                kev: RefCell::new(kev.map(str::to_string)),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpTransport for ScriptedTransport {
        fn post_json(&self, url: &str, body: &str) -> Result<String, TransportError> {
            self.calls.borrow_mut().push(format!("POST {url}"));
            let _ = body;
            let mut queue = self.batch.borrow_mut();
            if queue.is_empty() {
                return Err(TransportError {
                    status: Some(500),
                    message: "no scripted batch response".into(),
                });
            }
            Ok(queue.remove(0))
        }

        fn get(&self, url: &str) -> Result<String, TransportError> {
            self.calls.borrow_mut().push(format!("GET {url}"));
            if url.contains("known_exploited") {
                return match self.kev.borrow().clone() {
                    Some(body) => Ok(body),
                    None => Err(TransportError {
                        status: Some(500),
                        message: "no kev".into(),
                    }),
                };
            }
            let mut queue = self.detail.borrow_mut();
            if queue.is_empty() {
                return Err(TransportError {
                    status: Some(404),
                    message: "no scripted detail".into(),
                });
            }
            Ok(queue.remove(0))
        }
    }

    fn cache(name: &str) -> Cache {
        let root =
            std::env::temp_dir().join(format!("mendicant-pipeline-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Cache::new(root)
    }

    fn release(id: &str, version: &str) -> OsRelease {
        OsRelease {
            id: Some(id.to_string()),
            version_id: Some(version.to_string()),
            ..Default::default()
        }
    }

    fn package(name: &str, version: &str) -> PackageRef {
        PackageRef {
            name: name.to_string(),
            version: version.to_string(),
            architecture: "amd64".to_string(),
        }
    }

    fn advisory(fixed: &str) -> String {
        format!(
            r#"{{"id":"OSV-2026-1","modified":"2026-01-01T00:00:00Z","aliases":["CVE-2026-0001"],
                "affected":[{{"package":{{"ecosystem":"Debian:12","name":"bash"}},
                "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
        )
    }

    // T-11: offline without any cached answer is unknown, never "no match"
    #[test]
    fn offline_without_cache_is_unknown_and_never_calls_out() {
        let transport = ScriptedTransport::new(Vec::new(), Vec::new(), None);
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("offline-empty");
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &Options::default(),
            1_000,
        );
        assert_eq!(outcome.report.findings.len(), 1);
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Unknown
        );
        assert_eq!(
            outcome.report.findings[0].reason,
            "no_cached_advisory_index"
        );
        assert!(
            transport.calls.borrow().is_empty(),
            "no request may be sent"
        );
    }

    // T-15 / privacy: a dry run must not transmit anything
    #[test]
    fn dry_run_shows_the_payload_and_sends_nothing() {
        let transport = ScriptedTransport::new(Vec::new(), Vec::new(), None);
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("dryrun");
        let options = Options {
            dry_run: true,
            online: true,
            ..Default::default()
        };
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2+b2")],
            &release("debian", "12"),
            "dpkg",
            &options,
            1_000,
        );
        let preview = outcome.preview.expect("preview present");
        assert_eq!(preview.queries.len(), 1);
        assert_eq!(preview.queries[0].package, "bash");
        assert_eq!(outcome.report.findings.len(), 0, "no verdicts in a dry run");
        assert!(transport.calls.borrow().is_empty(), "nothing may be sent");
    }

    // T-03 + T-08 + T-14: online roundtrip, cache fill, deterministic rerun
    #[test]
    fn online_roundtrip_then_offline_rerun_is_identical() {
        let transport = ScriptedTransport::new(
            vec![
                r#"{"results":[{"vulns":[{"id":"OSV-2026-1","modified":"2026-01-01T00:00:00Z"}]}]}"#,
            ],
            vec![&advisory("5.2.15-3")],
            None,
        );
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("roundtrip");
        let options = Options {
            online: true,
            ..Default::default()
        };
        let first = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &options,
            1_000,
        );
        assert_eq!(
            first.report.findings[0].applicability,
            Applicability::Affected
        );
        assert_eq!(
            first.report.findings[0].osv_id.as_deref(),
            Some("OSV-2026-1")
        );

        // second run: offline, from the cache that was just populated
        let offline_transport = ScriptedTransport::new(Vec::new(), Vec::new(), None);
        let offline_client = OsvClient::new(&offline_transport, OSV_BASE_URL);
        let second = run(
            &c,
            &offline_client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &Options::default(),
            1_000,
        );
        assert_eq!(
            serde_json::to_string(&first.report.findings[0]).unwrap(),
            serde_json::to_string(&second.report.findings[0]).unwrap(),
            "the same input must produce the same finding"
        );
        assert!(
            offline_transport.calls.borrow().is_empty(),
            "offline must not call out"
        );
    }

    #[test]
    fn fixed_version_yields_not_affected() {
        let transport = ScriptedTransport::new(
            vec![r#"{"results":[{"vulns":[{"id":"OSV-2026-1"}]}]}"#],
            vec![&advisory("5.2.15-3")],
            None,
        );
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("fixed");
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-9")],
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::NotAffected
        );
    }

    // T-06: an unmapped distribution never produces a verdict other than unknown
    #[test]
    fn unmapped_distribution_marks_everything_unknown() {
        let transport = ScriptedTransport::new(Vec::new(), Vec::new(), None);
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("mapping");
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2")],
            &release("arch", "rolling"),
            "dpkg",
            &Options::default(),
            1_000,
        );
        assert!(outcome.report.mapping_issue.is_some());
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Unknown
        );
        assert_eq!(outcome.report.findings[0].reason, "ecosystem_not_supported");
    }

    // T-09: KEV membership raises the exploitation flag but never changes the verdict
    #[test]
    fn kev_marks_known_exploitation_only() {
        let kev_doc = r#"{"catalogVersion":"2026.01.01","dateReleased":"2026-01-01T00:00:00Z","count":1,
            "vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"v","product":"p","dueDate":"2026-02-01"}]}"#;
        let transport = ScriptedTransport::new(
            vec![r#"{"results":[{"vulns":[{"id":"OSV-2026-1"}]}]}"#],
            vec![&advisory("5.2.15-3")],
            Some(kev_doc),
        );
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("kev");
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        let finding = &outcome.report.findings[0];
        assert!(finding.known_exploitation);
        assert_eq!(finding.kev_due_date.as_deref(), Some("2026-02-01"));
        assert_eq!(finding.applicability, Applicability::Affected);
    }

    // A failed query is an explicit error state, never an empty result
    #[test]
    fn failed_batch_marks_unknown_with_source_error() {
        let transport = ScriptedTransport::new(Vec::new(), Vec::new(), None); // POST -> 500
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("sourcefail");
        let outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Unknown
        );
        assert_eq!(outcome.report.findings[0].reason, "osv_query_failed");
    }

    // Contract test against real data: the 42 packages are genuine
    // `rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}'` output from a Rocky Linux 9.5
    // database, the advisory records were fetched from api.osv.dev and reduced
    // to the fields the agent reads. Eleven of them carry an advisory whose
    // range starts at 0 and fixes a version newer than the installed one.
    #[test]
    fn rocky9_real_data_produces_the_expected_verdicts() {
        use std::path::PathBuf;

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/osv");
        let index: std::collections::BTreeMap<String, Vec<String>> = serde_json::from_str(
            include_str!("../../../tests/fixtures/osv/rocky9-index.json"),
        )
        .expect("index parses");

        let packages: Vec<PackageRef> = include_str!("../../../tests/fixtures/rpm-qa-rocky9.txt")
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                (fields.len() == 3).then(|| PackageRef {
                    name: fields[0].to_string(),
                    version: fields[1].to_string(),
                    architecture: fields[2].to_string(),
                })
            })
            .collect();
        assert_eq!(packages.len(), 42, "fixture holds the full rpm database");

        struct FixtureTransport {
            index: std::collections::BTreeMap<String, Vec<String>>,
            dir: PathBuf,
        }

        impl HttpTransport for FixtureTransport {
            fn post_json(&self, _url: &str, body: &str) -> Result<String, TransportError> {
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                let results: Vec<serde_json::Value> = parsed["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|query| {
                        let name = query["package"]["name"].as_str().unwrap();
                        match self.index.get(name) {
                            Some(ids) => serde_json::json!({
                                "vulns": ids.iter().map(|id| serde_json::json!({ "id": id })).collect::<Vec<_>>()
                            }),
                            None => serde_json::json!({}),
                        }
                    })
                    .collect();
                Ok(serde_json::json!({ "results": results }).to_string())
            }

            fn get(&self, url: &str) -> Result<String, TransportError> {
                let id = url.rsplit('/').next().unwrap();
                let file = self
                    .dir
                    .join(format!("rocky9-{}.json", id.replace(':', "_")));
                std::fs::read_to_string(&file).map_err(|error| TransportError {
                    status: Some(404),
                    message: error.to_string(),
                })
            }
        }

        let transport = FixtureTransport {
            index: index.clone(),
            dir: fixtures,
        };
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let cache = cache("rocky-fixture");
        let release = OsRelease {
            id: Some("rocky".to_string()),
            version_id: Some("9.5".to_string()),
            ..Default::default()
        };

        let outcome = run(
            &cache,
            &client,
            &packages,
            &release,
            "rpm",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );

        assert_eq!(outcome.report.ecosystem.as_deref(), Some("Rocky Linux:9"));
        // 11 packages carry advisories; sqlite-libs has two, so the finding
        // count is 12 while the package count stays 31 unmatched + 11 matched.
        assert_eq!(
            outcome.report.summary.affected, 12,
            "advisories fix newer versions"
        );
        let distinct: std::collections::BTreeSet<&str> = outcome
            .report
            .findings
            .iter()
            .filter(|finding| finding.applicability == Applicability::Affected)
            .map(|finding| finding.package.as_str())
            .collect();
        assert_eq!(distinct.len(), 11, "eleven distinct packages are affected");
        assert_eq!(outcome.report.summary.no_known_match, 31);
        assert_eq!(
            outcome.report.summary.unknown, 0,
            "no verdict may be undecided"
        );

        // Epoch handling: dbus-libs carries epoch 1 on both sides.
        let dbus = outcome
            .report
            .findings
            .iter()
            .find(|finding| finding.package == "dbus-libs")
            .expect("dbus-libs finding");
        assert_eq!(dbus.applicability, Applicability::Affected);
        assert!(dbus.installed_version.starts_with("1:"));
        assert!(dbus.fixed_versions.iter().any(|v| v.starts_with("1:")));
    }

    // A failing collector must not look like a clean result: the report carries
    // the warning and no finding may keep a confident verdict.
    #[test]
    fn inventory_warning_lifts_every_verdict_to_unknown() {
        let transport = ScriptedTransport::new(
            vec![r#"{"results":[{"vulns":[{"id":"OSV-2026-1"}]}]}"#],
            vec![&advisory("5.2.15-3")],
            None,
        );
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("inventory-warning");
        let mut outcome = run(
            &c,
            &client,
            &[package("bash", "5.2.15-2")],
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Affected
        );

        apply_inventory_status(
            &mut outcome.report,
            Some("could not run /usr/bin/dpkg-query: permission denied"),
            true,
        );

        assert_eq!(
            outcome.report.inventory_warning.as_deref(),
            Some("could not run /usr/bin/dpkg-query: permission denied")
        );
        assert!(outcome.report.inventory_truncated);
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Unknown
        );
        assert_eq!(outcome.report.findings[0].reason, "inventory_unavailable");
        assert_eq!(outcome.report.summary.affected, 0);
        assert_eq!(outcome.report.summary.unknown, 1);
    }

    // A cached query index that is older than the freshness limit is not an
    // answer: it must not produce no_known_match.
    #[test]
    fn stale_query_index_yields_unknown() {
        let transport = ScriptedTransport::new(vec![r#"{"results":[{}]}"#], Vec::new(), None);
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("stale-index");
        let packages = [package("bash", "5.2.15-2")];
        // seed the index at t=1000
        run(
            &c,
            &client,
            &packages,
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        // read it much later with a one-minute freshness window
        let offline = OsvClient::new(FixturelessTransport, OSV_BASE_URL);
        let outcome = run(
            &c,
            &offline,
            &packages,
            &release("debian", "12"),
            "dpkg",
            &Options {
                max_age_seconds: 60,
                ..Default::default()
            },
            5_000,
        );
        assert_eq!(
            outcome.report.findings[0].applicability,
            Applicability::Unknown
        );
        assert_eq!(outcome.report.findings[0].reason, "cached_index_stale");
        assert!(outcome.report.findings[0].stale);
    }

    /// Transport that fails every call; used where no network may happen.
    struct FixturelessTransport;

    impl HttpTransport for FixturelessTransport {
        fn post_json(&self, _url: &str, _body: &str) -> Result<String, TransportError> {
            Err(TransportError {
                status: Some(500),
                message: "offline run".into(),
            })
        }
        fn get(&self, _url: &str) -> Result<String, TransportError> {
            Err(TransportError {
                status: Some(500),
                message: "offline run".into(),
            })
        }
    }

    #[test]
    fn stale_cache_is_flagged() {
        let transport = ScriptedTransport::new(
            vec![r#"{"results":[{"vulns":[{"id":"OSV-2026-1"}]}]}"#],
            vec![&advisory("5.2.15-3")],
            None,
        );
        let client = OsvClient::new(&transport, OSV_BASE_URL);
        let c = cache("stale");
        let packages = [package("bash", "5.2.15-2")];
        // populate at t=1000
        run(
            &c,
            &client,
            &packages,
            &release("debian", "12"),
            "dpkg",
            &Options {
                online: true,
                ..Default::default()
            },
            1_000,
        );
        // read much later with a small freshness window
        let offline_transport = ScriptedTransport::new(Vec::new(), Vec::new(), None);
        let offline = OsvClient::new(&offline_transport, OSV_BASE_URL);
        let options = Options {
            max_age_seconds: 60,
            ..Default::default()
        };
        let outcome = run(
            &c,
            &offline,
            &packages,
            &release("debian", "12"),
            "dpkg",
            &options,
            5_000,
        );
        assert!(outcome.report.findings[0].stale);
        assert!(outcome.report.findings[0].confidence < 0.7);
    }
}
