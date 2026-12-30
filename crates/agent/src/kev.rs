//! CISA KEV catalogue import and validation.
//!
//! KEV is a prioritisation feed, not a package matcher: membership means the
//! CVE is known to be exploited in the wild, which says nothing about whether a
//! particular installed version is affected. This module therefore only answers
//! "is this CVE in the catalogue, and when was it added/due".

use serde::Deserialize;
use std::collections::BTreeSet;

/// A CVE identifier must look like CVE-YYYY-NNNN (at least four digits).
pub fn is_cve_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 13 || !value.starts_with("CVE-") {
        return false;
    }
    let rest = &value[4..];
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|byte| byte.is_ascii_digit())
        && year
            .parse::<u32>()
            .map(|year| (1999..=2100).contains(&year))
            == Ok(true)
        && number.len() >= 4
        && number.bytes().all(|byte| byte.is_ascii_digit())
}

#[derive(Debug, Clone, Deserialize)]
pub struct KevCatalog {
    #[serde(rename = "catalogVersion", default)]
    pub catalog_version: Option<String>,
    #[serde(rename = "dateReleased", default)]
    pub date_released: Option<String>,
    #[serde(default)]
    pub count: Option<usize>,
    #[serde(default)]
    pub vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(rename = "vendorProject", default)]
    pub vendor_project: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(rename = "dateAdded", default)]
    pub date_added: Option<String>,
    #[serde(rename = "dueDate", default)]
    pub due_date: Option<String>,
    #[serde(rename = "knownRansomwareCampaignUse", default)]
    pub known_ransomware_campaign_use: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KevError {
    /// The declared `count` does not match the number of entries.
    CountMismatch { declared: usize, actual: usize },
    /// An entry carries an identifier that is not a CVE.
    InvalidCveId(String),
    /// The same CVE appears twice.
    DuplicateCveId(String),
    /// The document does not parse.
    Parse(String),
}

impl std::fmt::Display for KevError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CountMismatch { declared, actual } => write!(
                formatter,
                "KEV count mismatch: declared {declared}, found {actual} entries"
            ),
            Self::InvalidCveId(id) => write!(formatter, "KEV entry has an invalid CVE id: {id}"),
            Self::DuplicateCveId(id) => write!(formatter, "KEV lists {id} more than once"),
            Self::Parse(message) => write!(formatter, "KEV document invalid: {message}"),
        }
    }
}

impl std::error::Error for KevError {}

impl KevCatalog {
    /// Parse and validate a KEV document.
    ///
    /// The declared count is treated as a checksum: a feed that claims 1500
    /// entries but ships 1200 is a truncated download, not a smaller catalogue.
    pub fn parse(json: &str) -> Result<Self, KevError> {
        let catalog: Self =
            serde_json::from_str(json).map_err(|error| KevError::Parse(error.to_string()))?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<(), KevError> {
        if let Some(declared) = self.count {
            if declared != self.vulnerabilities.len() {
                return Err(KevError::CountMismatch {
                    declared,
                    actual: self.vulnerabilities.len(),
                });
            }
        }
        let mut seen = BTreeSet::new();
        for entry in &self.vulnerabilities {
            if !is_cve_id(&entry.cve_id) {
                return Err(KevError::InvalidCveId(entry.cve_id.clone()));
            }
            if !seen.insert(entry.cve_id.clone()) {
                return Err(KevError::DuplicateCveId(entry.cve_id.clone()));
            }
        }
        Ok(())
    }

    pub fn entry(&self, cve: &str) -> Option<&KevEntry> {
        self.vulnerabilities
            .iter()
            .find(|entry| entry.cve_id.eq_ignore_ascii_case(cve))
    }

    /// True when any of the given identifiers is in the catalogue.
    pub fn exploitation_signal(&self, identifiers: &[String]) -> Option<&KevEntry> {
        identifiers
            .iter()
            .find_map(|identifier| self.entry(identifier))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog(count: usize, entries: &[&str]) -> String {
        let items: Vec<String> = entries
            .iter()
            .map(|cve| format!(r#"{{"cveID":"{cve}","vendorProject":"v","product":"p"}}"#))
            .collect();
        format!(
            r#"{{"catalogVersion":"2026.01.01","dateReleased":"2026-01-01T00:00:00Z","count":{count},"vulnerabilities":[{}]}}"#,
            items.join(",")
        )
    }

    #[test]
    fn accepts_a_consistent_catalog() {
        let parsed = KevCatalog::parse(&catalog(2, &["CVE-2026-0001", "CVE-2026-12345"]));
        assert!(parsed.is_ok());
        let catalog = parsed.unwrap();
        assert_eq!(
            catalog.date_released.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert!(
            catalog.entry("cve-2026-0001").is_some(),
            "lookup is case-insensitive"
        );
    }

    // T-09: KEV enrichment
    #[test]
    fn finds_member_and_returns_entry() {
        let catalog = KevCatalog::parse(&catalog(1, &["CVE-2026-0001"])).unwrap();
        let entry = catalog.entry("CVE-2026-0001").expect("entry present");
        assert_eq!(entry.vendor_project.as_deref(), Some("v"));
        let signal = catalog
            .exploitation_signal(&["CVE-2020-9999".to_string(), "CVE-2026-0001".to_string()]);
        assert!(signal.is_some());
    }

    // T-10: not in KEV
    #[test]
    fn absent_cve_yields_no_signal() {
        let catalog = KevCatalog::parse(&catalog(1, &["CVE-2026-0001"])).unwrap();
        assert!(catalog
            .exploitation_signal(&["CVE-2026-0002".to_string()])
            .is_none());
    }

    #[test]
    fn rejects_count_mismatch() {
        let error = KevCatalog::parse(&catalog(5, &["CVE-2026-0001"])).unwrap_err();
        assert_eq!(
            error,
            KevError::CountMismatch {
                declared: 5,
                actual: 1
            }
        );
    }

    #[test]
    fn rejects_invalid_and_duplicate_ids() {
        assert_eq!(
            KevCatalog::parse(&catalog(1, &["CVE-26-1"])).unwrap_err(),
            KevError::InvalidCveId("CVE-26-1".to_string())
        );
        assert_eq!(
            KevCatalog::parse(&catalog(2, &["CVE-2026-0001", "CVE-2026-0001"])).unwrap_err(),
            KevError::DuplicateCveId("CVE-2026-0001".to_string())
        );
    }

    #[test]
    fn cve_format_rules() {
        assert!(is_cve_id("CVE-2021-44228"));
        assert!(is_cve_id("CVE-2026-12345"));
        assert!(!is_cve_id("CVE-2021-123"));
        assert!(!is_cve_id("GHSA-xxxx-yyyy-zzzz"));
        assert!(!is_cve_id("CVE-1800-1234"));
        assert!(!is_cve_id(""));
    }

    #[test]
    fn rejects_unparsable_json() {
        assert!(matches!(
            KevCatalog::parse("{ not json"),
            Err(KevError::Parse(_))
        ));
    }
}
