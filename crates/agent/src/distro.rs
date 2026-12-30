//! Distribution identification and the ecosystem allowlist.
//!
//! Phase 2 only maps a host to an OSV ecosystem when the pair
//! (distribution id, version) appears in a released allowlist. Everything else
//! stays `unknown` with a reason code — guessing an ecosystem would produce
//! confident but wrong verdicts, which is worse than admitting ignorance.

use std::fs;

/// Fields of `/etc/os-release` that matter for matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    pub id: Option<String>,
    pub version_id: Option<String>,
    pub id_like: Option<String>,
    pub version_codename: Option<String>,
    pub pretty_name: Option<String>,
}

impl OsRelease {
    pub fn parse(contents: &str) -> Self {
        let mut release = Self::default();
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw)) = line.split_once('=') else {
                continue;
            };
            let value = unquote(raw.trim());
            match key.trim() {
                "ID" => release.id = Some(value),
                "VERSION_ID" => release.version_id = Some(value),
                "ID_LIKE" => release.id_like = Some(value),
                "VERSION_CODENAME" => release.version_codename = Some(value),
                "PRETTY_NAME" => release.pretty_name = Some(value),
                _ => {}
            }
        }
        release
    }

    pub fn read_default_path() -> Self {
        fs::read_to_string("/etc/os-release")
            .map(|contents| Self::parse(&contents))
            .unwrap_or_default()
    }
}

fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

/// One released distribution → OSV ecosystem mapping.
pub struct EcosystemRule {
    /// `ID` from `/etc/os-release`.
    pub distro_id: &'static str,
    /// Prefix match on `VERSION_ID`; a major-version prefix keeps the rule
    /// stable across point releases while still refusing a different major.
    pub version_prefix: &'static str,
    /// Exact OSV ecosystem name — case and spelling matter.
    pub ecosystem: &'static str,
}

/// Released mappings. Adding an entry is a deliberate act: each one claims that
/// package naming, version semantics and OSV coverage were checked for that
/// distribution. Debian and Ubuntu are covered by the cross-distribution tests
/// in `tests/cross-distro`. Rocky Linux 9 was released after the name-level
/// validation documented in `docs/RPM_ECOSYSTEM_VALIDATION.md`: 11 of 42 real
/// packages returned advisories and every one of them listed the exact binary
/// package name plus an epoch-carrying RPM range.
pub const ECOSYSTEM_ALLOWLIST: &[EcosystemRule] = &[
    EcosystemRule {
        distro_id: "debian",
        version_prefix: "12",
        // OSV carries the release in the ecosystem name: "Debian:12".
        ecosystem: "Debian:12",
    },
    EcosystemRule {
        distro_id: "ubuntu",
        version_prefix: "24.04",
        // Ubuntu's OSV ecosystem name includes the LTS marker.
        ecosystem: "Ubuntu:24.04:LTS",
    },
    EcosystemRule {
        distro_id: "rocky",
        version_prefix: "9",
        // Rocky publishes per-binary entries ("dbus-libs", not "dbus") with a
        // purl of pkg:rpm/rocky-linux/<binary>?distro=rocky-linux-9&epoch=<n>.
        ecosystem: "Rocky Linux:9",
    },
];

/// Why a host or package could not be mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingIssue {
    /// `/etc/os-release` had no `ID`.
    MissingDistributionId,
    /// `ID` present but no allowlist entry matches it.
    UnsupportedDistribution { id: String },
    /// Distribution known, but this major version is not released for matching.
    UnsupportedVersion {
        id: String,
        version_id: Option<String>,
    },
    /// Package manager has no adapter at all.
    UnsupportedPackageManager { manager: String },
}

impl MappingIssue {
    /// Stable, machine-readable reason code used in findings.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingDistributionId => "distro_id_missing",
            Self::UnsupportedDistribution { .. } => "ecosystem_not_supported",
            Self::UnsupportedVersion { .. } => "distro_version_not_supported",
            Self::UnsupportedPackageManager { .. } => "package_manager_not_supported",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::MissingDistributionId => {
                "/etc/os-release has no ID; the ecosystem cannot be determined".to_string()
            }
            Self::UnsupportedDistribution { id } => {
                format!("distribution '{id}' is not on the released ecosystem allowlist")
            }
            Self::UnsupportedVersion { id, version_id } => match version_id {
                Some(version) => format!(
                    "distribution '{id}' version '{version}' has no released ecosystem mapping"
                ),
                None => format!("distribution '{id}' has no VERSION_ID, so the version is unknown"),
            },
            Self::UnsupportedPackageManager { manager } => {
                format!("package manager '{manager}' has no matching adapter")
            }
        }
    }
}

/// Resolve the OSV ecosystem for a host.
pub fn ecosystem_for(
    release: &OsRelease,
    package_manager: &str,
) -> Result<&'static str, MappingIssue> {
    if package_manager != "dpkg" && package_manager != "rpm" {
        return Err(MappingIssue::UnsupportedPackageManager {
            manager: package_manager.to_string(),
        });
    }
    let Some(id) = release
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    else {
        return Err(MappingIssue::MissingDistributionId);
    };
    let id = id.to_ascii_lowercase();
    let version = release.version_id.as_deref().map(str::trim);

    // A version-specific rule only applies when the version matches; if the
    // distribution is known but no version rule matches, that is a distinct,
    // more precise reason than "unknown distribution".
    let mut known_distribution = false;
    for rule in ECOSYSTEM_ALLOWLIST {
        if rule.distro_id != id {
            continue;
        }
        known_distribution = true;
        if let Some(version) = version {
            if version.starts_with(rule.version_prefix) {
                return Ok(rule.ecosystem);
            }
        }
    }
    if known_distribution {
        Err(MappingIssue::UnsupportedVersion {
            id,
            version_id: version.map(str::to_string),
        })
    } else {
        Err(MappingIssue::UnsupportedDistribution { id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(id: &str, version: &str) -> OsRelease {
        OsRelease {
            id: Some(id.to_string()),
            version_id: Some(version.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn parses_quoted_and_unquoted_values() {
        let parsed = OsRelease::parse(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nID_LIKE=\"debian\"\nVERSION_CODENAME=bookworm\n",
        );
        assert_eq!(parsed.id.as_deref(), Some("debian"));
        assert_eq!(parsed.version_id.as_deref(), Some("12"));
        assert_eq!(parsed.version_codename.as_deref(), Some("bookworm"));
        assert_eq!(
            parsed.pretty_name.as_deref(),
            Some("Debian GNU/Linux 12 (bookworm)")
        );
    }

    #[test]
    fn ignores_comments_and_blank_lines() {
        let parsed = OsRelease::parse("# comment\n\nID=rocky\nVERSION_ID=9.5\n");
        assert_eq!(parsed.id.as_deref(), Some("rocky"));
    }

    // T-06: unmappable distribution
    #[test]
    fn unknown_distribution_stays_unknown() {
        let issue = ecosystem_for(&release("arch", "rolling"), "dpkg").unwrap_err();
        assert_eq!(issue.code(), "ecosystem_not_supported");
    }

    #[test]
    fn known_distribution_with_other_major_version_is_rejected() {
        let issue = ecosystem_for(&release("debian", "13"), "dpkg").unwrap_err();
        assert_eq!(issue.code(), "distro_version_not_supported");
    }

    #[test]
    fn missing_distribution_id_is_reported() {
        let issue = ecosystem_for(&OsRelease::default(), "dpkg").unwrap_err();
        assert_eq!(issue.code(), "distro_id_missing");
    }

    #[test]
    fn unsupported_package_manager_is_reported() {
        let issue = ecosystem_for(&release("debian", "12"), "pacman").unwrap_err();
        assert_eq!(issue.code(), "package_manager_not_supported");
    }

    #[test]
    fn debian_and_ubuntu_are_on_the_allowlist() {
        assert_eq!(
            ecosystem_for(&release("debian", "12"), "dpkg"),
            Ok("Debian:12")
        );
        assert_eq!(
            ecosystem_for(&release("debian", "12.5"), "dpkg"),
            Ok("Debian:12")
        );
        assert_eq!(
            ecosystem_for(&release("ubuntu", "24.04"), "dpkg"),
            Ok("Ubuntu:24.04:LTS")
        );
    }

    // T-16 is about package-name case; distribution ids are case-insensitive
    // per os-release, so ID=Debian must still resolve.
    #[test]
    fn distribution_id_is_case_insensitive() {
        assert_eq!(
            ecosystem_for(&release("Debian", "12"), "dpkg"),
            Ok("Debian:12")
        );
    }

    // Rocky Linux 9 is released after the name-level validation in
    // docs/RPM_ECOSYSTEM_VALIDATION.md. AlmaLinux stays out: its namings were
    // never checked, and Rocky results must not be transferred blind.
    #[test]
    fn rocky9_is_released_while_almalinux_is_not() {
        assert_eq!(
            ecosystem_for(&release("rocky", "9.5"), "rpm"),
            Ok("Rocky Linux:9")
        );
        assert_eq!(
            ecosystem_for(&release("rocky", "9"), "rpm"),
            Ok("Rocky Linux:9")
        );
        assert_eq!(
            ecosystem_for(&release("rocky", "10.0"), "rpm")
                .unwrap_err()
                .code(),
            "distro_version_not_supported"
        );
        let alma = ecosystem_for(&release("almalinux", "9.5"), "rpm").unwrap_err();
        assert_eq!(alma.code(), "ecosystem_not_supported");
    }
}
