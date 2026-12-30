//! Verdict vocabulary and the matching rules for one advisory against one version.
//!
//! | state | meaning |
//! |---|---|
//! | `affected` | a matching advisory's range contains the installed version |
//! | `not_affected` | a matching advisory exists and the version is outside every range |
//! | `no_known_match` | the source answered and had nothing — explicitly not a safety statement |
//! | `unknown` | mapping, data or version semantics are insufficient |
//! | `stale` | a flag that can accompany any verdict when the data is too old |
//!
//! An empty API answer never becomes `not_affected`, and an unmapped distribution
//! never produces any verdict other than `unknown`.

use crate::distro::MappingIssue;
use crate::osv::{Affected, RangeEvent, Vulnerability};
use crate::version;
use serde::Serialize;
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Applicability {
    Affected,
    NotAffected,
    NoKnownMatch,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub finding_id: String,
    pub package: String,
    pub installed_version: String,
    pub architecture: String,
    pub ecosystem: String,
    pub applicability: Applicability,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osv_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixed_versions: Vec<String>,
    pub known_exploitation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev_due_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev_vendor_product: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kev_known_ransomware: bool,
    pub stale: bool,
    pub data_age_seconds: u64,
    pub confidence: f32,
    pub source: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub packages_checked: usize,
    pub advisories_considered: usize,
    pub affected: usize,
    pub not_affected: usize,
    pub no_known_match: usize,
    pub unknown: usize,
    pub stale: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VulnReport {
    pub schema_version: String,
    pub generated_at_unix: u64,
    pub mode: String,
    /// Set when the package collector itself reported a problem. Any verdict
    /// derived from an incomplete or unavailable inventory is `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_warning: Option<String>,
    /// True when the inventory was cut off by --max-packages.
    pub inventory_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping_issue: Option<MappingIssueReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev_catalog_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev_catalog_released_at: Option<String>,
    /// True when the KEV catalogue used for enrichment is older than the
    /// freshness limit; exploitation flags may then be outdated.
    pub kev_stale: bool,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappingIssueReport {
    pub code: String,
    pub detail: String,
}

impl From<&MappingIssue> for MappingIssueReport {
    fn from(issue: &MappingIssue) -> Self {
        Self {
            code: issue.code().to_string(),
            detail: issue.describe(),
        }
    }
}

/// Version comparison for an ecosystem. Debian-family ecosystems use dpkg
/// ordering, everything else rpm ordering — never semver.
fn comparator(ecosystem: &str) -> fn(&str, &str) -> Option<Ordering> {
    // OSV names carry the release: "Debian:12", "Ubuntu:24.04:LTS".
    if ecosystem.starts_with("Debian") || ecosystem.starts_with("Ubuntu") {
        version::compare_dpkg
    } else {
        version::compare_rpm
    }
}

/// Decide whether one advisory applies to one installed version.
pub fn evaluate(
    package: &str,
    installed_version: &str,
    ecosystem: &str,
    vulnerability: &Vulnerability,
) -> (Applicability, String, Vec<String>) {
    if vulnerability.withdrawn.is_some() {
        return (
            Applicability::Unknown,
            "advisory_withdrawn".to_string(),
            Vec::new(),
        );
    }

    let relevant: Vec<&Affected> = vulnerability
        .affected
        .iter()
        .filter(|affected| {
            let name_matches = affected
                .package
                .as_ref()
                .and_then(|package| package.name.as_deref())
                .map(|name| name == package)
                .unwrap_or(false);
            let ecosystem_matches = affected
                .package
                .as_ref()
                .and_then(|package| package.ecosystem.as_deref())
                .map(|value| value.eq_ignore_ascii_case(ecosystem))
                .unwrap_or(false);
            name_matches && ecosystem_matches
        })
        .collect();

    if relevant.is_empty() {
        return (
            Applicability::Unknown,
            "advisory_for_other_package_or_ecosystem".to_string(),
            Vec::new(),
        );
    }

    let compare = comparator(ecosystem);
    let mut fixed_versions = Vec::new();
    let mut undecidable = false;
    let mut block_without_data = false;

    for affected in relevant {
        // Ranges first: they carry the machine-readable introduced/fixed pairs
        // and are authoritative. OSV's `versions` list is an enumeration that
        // can lag behind a fix, so using it first produced "affected" verdicts
        // for versions a range already considered fixed (found against the live
        // API with Debian bookworm data).
        //
        // The flags are per block. An earlier version shared them across all
        // `affected` blocks, so a record that mixes one block with ranges and
        // another with only `versions` skipped the version list of the second
        // block — the verdict then depended on the JSON order and could report
        // `not_affected` for a version the advisory explicitly lists.
        let mut block_has_range = false;
        for range in &affected.ranges {
            if range.events.is_empty() {
                // a range without events states nothing about versions
                continue;
            }
            block_has_range = true;
            for event in &range.events {
                if let Some(fixed) = &event.fixed {
                    fixed_versions.push(fixed.clone());
                }
            }
            match version_in_range(installed_version, &range.events, compare) {
                Some(true) => {
                    return (
                        Applicability::Affected,
                        "version_in_affected_range".to_string(),
                        fixed_versions,
                    );
                }
                Some(false) => {}
                None => undecidable = true,
            }
        }

        // Only when *this* block has no usable range, fall back to its explicit
        // version list.
        if !block_has_range {
            if affected.versions.is_empty() {
                block_without_data = true;
            } else {
                if affected
                    .versions
                    .iter()
                    .any(|entry| entry == installed_version)
                {
                    return (
                        Applicability::Affected,
                        "version_listed".to_string(),
                        fixed_versions,
                    );
                }
            }
        }
    }

    if undecidable {
        return (
            Applicability::Unknown,
            "version_range_not_interpretable".to_string(),
            fixed_versions,
        );
    }

    if block_without_data {
        // one block said nothing at all: the record as a whole cannot support a
        // "not affected" claim
        return (
            Applicability::Unknown,
            "advisory_block_without_version_data".to_string(),
            fixed_versions,
        );
    }

    fixed_versions.sort();
    fixed_versions.dedup();
    (
        Applicability::NotAffected,
        "version_outside_all_affected_ranges".to_string(),
        fixed_versions,
    )
}

/// Evaluate OSV range events against one version.
fn version_in_range(
    installed: &str,
    events: &[RangeEvent],
    compare: fn(&str, &str) -> Option<Ordering>,
) -> Option<bool> {
    let mut open: Option<Option<String>> = None;

    for event in events {
        if let Some(introduced) = &event.introduced {
            open = Some(if introduced == "0" {
                None
            } else {
                Some(introduced.clone())
            });
        }
        if let Some(fixed) = &event.fixed {
            if let Some(start) = open.take() {
                if inside(installed, start.as_deref(), Some(fixed), false, compare)? {
                    return Some(true);
                }
            }
        }
        if let Some(last_affected) = &event.last_affected {
            if let Some(start) = open.take() {
                if inside(
                    installed,
                    start.as_deref(),
                    Some(last_affected),
                    true,
                    compare,
                )? {
                    return Some(true);
                }
            }
        }
        if let Some(limit) = &event.limit {
            if let Some(start) = open.take() {
                if inside(installed, start.as_deref(), Some(limit), false, compare)? {
                    return Some(true);
                }
            }
        }
    }

    if let Some(start) = open.take() {
        if let Some(start) = start.as_deref() {
            if compare(installed, start)? == Ordering::Less {
                return Some(false);
            }
        }
        return Some(true);
    }

    Some(false)
}

fn inside(
    installed: &str,
    start: Option<&str>,
    end: Option<&str>,
    inclusive_end: bool,
    compare: fn(&str, &str) -> Option<Ordering>,
) -> Option<bool> {
    if let Some(start) = start {
        if compare(installed, start)? == Ordering::Less {
            return Some(false);
        }
    }
    if let Some(end) = end {
        let ordering = compare(installed, end)?;
        let before_end = if inclusive_end {
            ordering != Ordering::Greater
        } else {
            ordering == Ordering::Less
        };
        if !before_end {
            return Some(false);
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{Affected, AffectedPackage, Range};

    fn vulnerability(events: Vec<RangeEvent>, withdrawn: bool) -> Vulnerability {
        Vulnerability {
            id: "OSV-2026-1".to_string(),
            modified: Some("2026-01-01T00:00:00Z".to_string()),
            withdrawn: if withdrawn {
                Some("2026-02-01T00:00:00Z".to_string())
            } else {
                None
            },
            aliases: vec!["CVE-2026-0001".to_string()],
            summary: None,
            severity: Vec::new(),
            affected: vec![Affected {
                package: Some(AffectedPackage {
                    ecosystem: Some("Debian:12".to_string()),
                    name: Some("bash".to_string()),
                }),
                ranges: vec![Range {
                    kind: Some("ECOSYSTEM".to_string()),
                    events,
                }],
                versions: Vec::new(),
            }],
        }
    }

    fn introduced_fixed(introduced: &str, fixed: &str) -> RangeEvent {
        RangeEvent {
            introduced: Some(introduced.to_string()),
            fixed: Some(fixed.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn version_inside_range_is_affected() {
        let advisory = vulnerability(vec![introduced_fixed("0", "5.2.15-3")], false);
        let (state, reason, fixed) = evaluate("bash", "5.2.15-2+b2", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Affected);
        assert_eq!(reason, "version_in_affected_range");
        assert_eq!(fixed, vec!["5.2.15-3"]);
    }

    #[test]
    fn version_past_the_fix_is_not_affected() {
        let advisory = vulnerability(vec![introduced_fixed("0", "5.2.15-3")], false);
        let (state, reason, _) = evaluate("bash", "5.2.15-4", "Debian:12", &advisory);
        assert_eq!(state, Applicability::NotAffected);
        assert_eq!(reason, "version_outside_all_affected_ranges");
    }

    #[test]
    fn version_before_the_introduced_marker_is_not_affected() {
        let advisory = vulnerability(vec![introduced_fixed("5.0", "5.2.15-3")], false);
        let (state, _, _) = evaluate("bash", "4.9", "Debian:12", &advisory);
        assert_eq!(state, Applicability::NotAffected);
    }

    #[test]
    fn other_package_is_unknown_not_safe() {
        let advisory = vulnerability(vec![introduced_fixed("0", "1.0")], false);
        let (state, reason, _) = evaluate("libfoo", "1.0", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        assert_eq!(reason, "advisory_for_other_package_or_ecosystem");
    }

    #[test]
    fn other_ecosystem_is_unknown() {
        let advisory = vulnerability(vec![introduced_fixed("0", "1.0")], false);
        let (state, _, _) = evaluate("bash", "1.0", "Ubuntu:24.04:LTS", &advisory);
        assert_eq!(state, Applicability::Unknown);
    }

    #[test]
    fn unparseable_versions_yield_unknown() {
        let advisory = vulnerability(vec![introduced_fixed("0", "5.2.15-3")], false);
        let (state, reason, _) = evaluate("bash", "not-a-version:x", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        assert_eq!(reason, "version_range_not_interpretable");
    }

    #[test]
    fn withdrawn_advisory_is_unknown() {
        let advisory = vulnerability(vec![introduced_fixed("0", "1.0")], true);
        let (state, reason, _) = evaluate("bash", "0.9", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        assert_eq!(reason, "advisory_withdrawn");
    }

    #[test]
    fn advisory_without_version_data_is_unknown() {
        let advisory = vulnerability(Vec::new(), false);
        let (state, reason, _) = evaluate("bash", "1.0", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        // the reason names the block, because a record can carry several
        assert_eq!(reason, "advisory_block_without_version_data");
    }

    #[test]
    fn last_affected_is_inclusive() {
        let advisory = vulnerability(
            vec![RangeEvent {
                introduced: Some("0".to_string()),
                last_affected: Some("5.2.15-3".to_string()),
                ..Default::default()
            }],
            false,
        );
        assert_eq!(
            evaluate("bash", "5.2.15-3", "Debian:12", &advisory).0,
            Applicability::Affected
        );
        assert_eq!(
            evaluate("bash", "5.2.15-4", "Debian:12", &advisory).0,
            Applicability::NotAffected
        );
    }

    #[test]
    fn multiple_ranges_are_all_considered() {
        let advisory = vulnerability(
            vec![
                introduced_fixed("1.0", "1.5"),
                introduced_fixed("2.0", "2.3"),
            ],
            false,
        );
        assert_eq!(
            evaluate("bash", "1.2", "Debian:12", &advisory).0,
            Applicability::Affected
        );
        assert_eq!(
            evaluate("bash", "1.7", "Debian:12", &advisory).0,
            Applicability::NotAffected
        );
        assert_eq!(
            evaluate("bash", "2.2", "Debian:12", &advisory).0,
            Applicability::Affected
        );
        assert_eq!(
            evaluate("bash", "2.9", "Debian:12", &advisory).0,
            Applicability::NotAffected
        );
    }

    #[test]
    fn rpm_ecosystem_uses_rpm_ordering() {
        let advisory = Vulnerability {
            id: "OSV-2026-2".to_string(),
            modified: None,
            withdrawn: None,
            aliases: Vec::new(),
            summary: None,
            severity: Vec::new(),
            affected: vec![Affected {
                package: Some(AffectedPackage {
                    ecosystem: Some("Rocky Linux".to_string()),
                    name: Some("bash".to_string()),
                }),
                ranges: vec![Range {
                    kind: Some("ECOSYSTEM".to_string()),
                    events: vec![introduced_fixed("0", "5.1.8-9.el9")],
                }],
                versions: Vec::new(),
            }],
        };
        assert_eq!(
            evaluate("bash", "5.1.8-8.el9", "Rocky Linux", &advisory).0,
            Applicability::Affected
        );
        assert_eq!(
            evaluate("bash", "5.1.8-10.el9", "Rocky Linux", &advisory).0,
            Applicability::NotAffected
        );
    }

    #[test]
    fn explicit_version_list_is_authoritative() {
        let mut advisory = vulnerability(Vec::new(), false);
        advisory.affected[0].versions = vec!["5.2.15-2+b2".to_string()];
        let (state, reason, _) = evaluate("bash", "5.2.15-2+b2", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Affected);
        assert_eq!(reason, "version_listed");
    }

    // Mixed advisory blocks: one with ranges, one with only a version list.
    // The verdict must not depend on the JSON order, and the listed version
    // must be reported as affected in both orders.
    fn mixed_blocks(range_first: bool) -> Vulnerability {
        let with_range = Affected {
            package: Some(AffectedPackage {
                ecosystem: Some("Debian:12".to_string()),
                name: Some("bash".to_string()),
            }),
            ranges: vec![Range {
                kind: Some("ECOSYSTEM".to_string()),
                events: vec![introduced_fixed("0", "1.0")],
            }],
            versions: Vec::new(),
        };
        let with_versions = Affected {
            package: Some(AffectedPackage {
                ecosystem: Some("Debian:12".to_string()),
                name: Some("bash".to_string()),
            }),
            ranges: Vec::new(),
            versions: vec!["2.0".to_string()],
        };
        let mut advisory = vulnerability(Vec::new(), false);
        advisory.affected = if range_first {
            vec![with_range, with_versions]
        } else {
            vec![with_versions, with_range]
        };
        advisory
    }

    #[test]
    fn mixed_blocks_are_order_independent() {
        for range_first in [true, false] {
            let advisory = mixed_blocks(range_first);
            let (state, reason, _) = evaluate("bash", "2.0", "Debian:12", &advisory);
            assert_eq!(
                state,
                Applicability::Affected,
                "order range_first={range_first} must still see the listed version (reason {reason})"
            );
            assert_eq!(reason, "version_listed");
        }
    }

    #[test]
    fn block_without_any_version_data_prevents_not_affected() {
        let mut advisory = vulnerability(vec![introduced_fixed("0", "1.0")], false);
        let mut empty_block = advisory.affected[0].clone();
        empty_block.ranges = Vec::new();
        empty_block.versions = Vec::new();
        advisory.affected.push(empty_block);
        let (state, reason, _) = evaluate("bash", "2.0", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        assert_eq!(reason, "advisory_block_without_version_data");
    }

    // T-16: package names are matched case-sensitively. "Bash" is not "bash",
    // and guessing would be worse than admitting ignorance.
    #[test]
    fn package_name_matching_is_case_sensitive() {
        let advisory = vulnerability(vec![introduced_fixed("0", "5.2.15-3")], false);
        let (state, reason, _) = evaluate("Bash", "5.2.15-2", "Debian:12", &advisory);
        assert_eq!(state, Applicability::Unknown);
        assert_eq!(reason, "advisory_for_other_package_or_ecosystem");
        // the exact spelling still matches
        assert_eq!(
            evaluate("bash", "5.2.15-2", "Debian:12", &advisory).0,
            Applicability::Affected
        );
    }
}
