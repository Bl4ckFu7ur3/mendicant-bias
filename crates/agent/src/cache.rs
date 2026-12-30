//! Local cache for OSV records and the KEV catalogue.
//!
//! The cache is what makes an offline run possible and what allows a
//! `not_affected` verdict without contacting anyone. It is therefore bounded,
//! atomic, verified and explicitly aged:
//!
//! * every entry is written to a temporary file and renamed into place, so a
//!   killed process cannot leave a half-written record;
//! * every entry carries a manifest with source, URL, fetch time and SHA-256;
//! * a corrupted record is detected and treated as absent;
//! * entries older than the freshness limit are reported as stale, never as
//!   current.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default freshness limit: data older than this is flagged stale.
pub const DEFAULT_MAX_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Hard cap on a single cached record.
pub const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub source: String,
    pub url: Option<String>,
    pub fetched_at_unix: u64,
    pub sha256: String,
    pub size: u64,
}

impl Manifest {
    pub fn age_seconds(&self, now_unix: u64) -> u64 {
        now_unix.saturating_sub(self.fetched_at_unix)
    }

    pub fn is_stale(&self, now_unix: u64, max_age_seconds: u64) -> bool {
        self.age_seconds(now_unix) > max_age_seconds
    }
}

#[derive(Debug)]
pub enum CacheError {
    Io(String),
    TooLarge { actual: usize },
    Corrupt { id: String, reason: String },
}

impl std::fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(message) => write!(formatter, "cache I/O error: {message}"),
            Self::TooLarge { actual } => write!(
                formatter,
                "cache entry of {actual} bytes exceeds the {MAX_ENTRY_BYTES} byte limit"
            ),
            Self::Corrupt { id, reason } => {
                write!(formatter, "cached record '{id}' is corrupt: {reason}")
            }
        }
    }
}

impl std::error::Error for CacheError {}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub struct Cache {
    root: PathBuf,
}

impl Cache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn vuln_dir(&self) -> PathBuf {
        self.root.join("osv")
    }

    fn kev_dir(&self) -> PathBuf {
        self.root.join("kev")
    }

    /// Write a record atomically: temporary file, fsync, rename.
    fn write_atomic(&self, path: &Path, contents: &[u8]) -> Result<(), CacheError> {
        if contents.len() > MAX_ENTRY_BYTES {
            return Err(CacheError::TooLarge {
                actual: contents.len(),
            });
        }
        let parent = path
            .parent()
            .ok_or_else(|| CacheError::Io("record path has no parent".to_string()))?;
        // 0700/0600: cache entries carry package names and versions in the
        // index, and a world-readable file would leak the installed software of
        // the user to every local account.
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| CacheError::Io(error.to_string()))?;
        let temp = parent.join(format!(
            ".{}.tmp-{}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("entry"),
            std::process::id()
        ));
        {
            let mut handle = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)
                .map_err(|error| CacheError::Io(error.to_string()))?;
            handle
                .write_all(contents)
                .map_err(|error| CacheError::Io(error.to_string()))?;
            handle
                .sync_all()
                .map_err(|error| CacheError::Io(error.to_string()))?;
        }
        fs::rename(&temp, path).map_err(|error| CacheError::Io(error.to_string()))?;
        Ok(())
    }

    fn record_path(&self, dir: PathBuf, key: &str, now: u64) -> PathBuf {
        // The file name is the SHA-256 of the key, not the key itself: index
        // entries are keyed by "ecosystem::package::version", and a readable
        // file name would expose the installed software to anyone who can list
        // the directory. Hashing also removes sanitize() collisions
        // ("RHSA-2026:1" vs "RHSA-2026_1") and the prefix ambiguity between
        // "CVE-2024-1234" and "CVE-2024-1234-1".
        //
        // The timestamp keeps older revisions side by side, so a refresh never
        // destroys the last known good copy before the new one is verified.
        dir.join(format!("{}-{now}.json", record_key(key)))
    }

    pub fn store_vulnerability(
        &self,
        id: &str,
        url: &str,
        body: &str,
        now: u64,
    ) -> Result<Manifest, CacheError> {
        let manifest = Manifest {
            source: "osv".to_string(),
            url: Some(url.to_string()),
            fetched_at_unix: now,
            sha256: sha256_hex(body.as_bytes()),
            size: body.len() as u64,
        };
        let path = self.record_path(self.vuln_dir(), id, now);
        self.write_atomic(&path, body.as_bytes())?;
        let manifest_path = path.with_extension("manifest.json");
        self.write_atomic(
            &manifest_path,
            serde_json::to_string(&manifest)
                .map_err(|error| CacheError::Io(error.to_string()))?
                .as_bytes(),
        )?;
        Ok(manifest)
    }

    /// Store an arbitrary record under `subdir` with a manifest.
    pub fn store_record(
        &self,
        subdir: &str,
        key: &str,
        url: Option<&str>,
        body: &str,
        now: u64,
    ) -> Result<Manifest, CacheError> {
        let manifest = Manifest {
            source: subdir.to_string(),
            url: url.map(str::to_string),
            fetched_at_unix: now,
            sha256: sha256_hex(body.as_bytes()),
            size: body.len() as u64,
        };
        let path = self.record_path(self.root.join(subdir), key, now);
        self.write_atomic(&path, body.as_bytes())?;
        let manifest_path = path.with_extension("manifest.json");
        self.write_atomic(
            &manifest_path,
            serde_json::to_string(&manifest)
                .map_err(|error| CacheError::Io(error.to_string()))?
                .as_bytes(),
        )?;
        Ok(manifest)
    }

    pub fn store_kev(&self, url: &str, body: &str, now: u64) -> Result<Manifest, CacheError> {
        let manifest = Manifest {
            source: "cisa-kev".to_string(),
            url: Some(url.to_string()),
            fetched_at_unix: now,
            sha256: sha256_hex(body.as_bytes()),
            size: body.len() as u64,
        };
        let path = self.record_path(self.kev_dir(), "catalog", now);
        self.write_atomic(&path, body.as_bytes())?;
        let manifest_path = path.with_extension("manifest.json");
        self.write_atomic(
            &manifest_path,
            serde_json::to_string(&manifest)
                .map_err(|error| CacheError::Io(error.to_string()))?
                .as_bytes(),
        )?;
        Ok(manifest)
    }

    /// Load the newest cached record for a key, verifying its digest.
    pub fn load_latest(
        &self,
        subdir: &str,
        key: &str,
    ) -> Result<Option<(String, Manifest)>, CacheError> {
        let dir = self.root.join(subdir);
        let digest = record_key(key);
        let prefix = format!("{digest}-");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(CacheError::Io(error.to_string())),
        };

        // Select by timestamp, not by file-name order: "…-999.json" sorts after
        // "…-1000.json" lexicographically, which silently returned the older
        // record. The stem must match the sanitized key plus "-<u64>" exactly, so
        // key "CVE-2024-1234" cannot pick up a record for "CVE-2024-1234-1".
        let mut newest: Option<(u64, PathBuf)> = None;
        for entry in entries {
            let entry = entry.map_err(|error| CacheError::Io(error.to_string()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(&prefix)
                || !name.ends_with(".json")
                || name.ends_with(".manifest.json")
            {
                continue;
            }
            let stem = name.trim_end_matches(".json");
            let Some((stored_key, stamp)) = stem.rsplit_once('-') else {
                continue;
            };
            if stored_key != digest {
                continue;
            }
            let Ok(stamp) = stamp.parse::<u64>() else {
                continue;
            };
            if newest
                .as_ref()
                .map(|(current, _)| stamp > *current)
                .unwrap_or(true)
            {
                newest = Some((stamp, entry.path()));
            }
        }

        let Some((_, path)) = newest else {
            return Ok(None);
        };
        let body = fs::read_to_string(&path).map_err(|error| CacheError::Io(error.to_string()))?;
        let manifest_path = path.with_extension("manifest.json");
        let manifest_text = match fs::read_to_string(&manifest_path) {
            Ok(text) => text,
            Err(_) => {
                return Err(CacheError::Corrupt {
                    id: key.to_string(),
                    reason: "manifest missing".to_string(),
                })
            }
        };
        let manifest: Manifest =
            serde_json::from_str(&manifest_text).map_err(|error| CacheError::Corrupt {
                id: key.to_string(),
                reason: format!("manifest invalid: {error}"),
            })?;
        let actual = sha256_hex(body.as_bytes());
        if actual != manifest.sha256 {
            return Err(CacheError::Corrupt {
                id: key.to_string(),
                reason: format!(
                    "digest mismatch (expected {}, got {actual})",
                    manifest.sha256
                ),
            });
        }
        Ok(Some((body, manifest)))
    }
}

/// Stable, opaque file-name stem for a cache key.
fn record_key(key: &str) -> String {
    sha256_hex(key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache(name: &str) -> Cache {
        let root = std::env::temp_dir().join(format!(
            "mendicant-cache-test-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        Cache::new(root)
    }

    #[test]
    fn stores_and_loads_a_record() {
        let cache = temp_cache("roundtrip");
        let manifest = cache
            .store_vulnerability(
                "OSV-2026-1",
                "https://api.osv.dev/v1/vulns/OSV-2026-1",
                "{}",
                1000,
            )
            .expect("store");
        assert_eq!(manifest.size, 2);
        let (body, loaded) = cache
            .load_latest("osv", "OSV-2026-1")
            .expect("load")
            .expect("present");
        assert_eq!(body, "{}");
        assert_eq!(loaded.sha256, manifest.sha256);
    }

    // T-12: corrupted manifest / digest mismatch must abort, not silently pass
    #[test]
    fn detects_digest_mismatch() {
        let cache = temp_cache("corrupt");
        cache
            .store_vulnerability("OSV-2026-2", "u", r#"{"a":1}"#, 1000)
            .expect("store");
        // corrupt the payload while keeping the manifest
        let dir = cache.vuln_dir();
        let entry = std::fs::read_dir(entry_dir(&dir))
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.to_string_lossy().ends_with(".json")
                    && !path.to_string_lossy().ends_with(".manifest.json")
            })
            .expect("payload present");
        fs::write(&entry, r#"{"a":2}"#).unwrap();

        let error = cache.load_latest("osv", "OSV-2026-2").unwrap_err();
        assert!(matches!(error, CacheError::Corrupt { .. }));
    }

    #[test]
    fn missing_cache_is_not_an_error() {
        let cache = temp_cache("empty");
        assert!(cache
            .load_latest("osv", "does-not-exist")
            .unwrap()
            .is_none());
    }

    // T-13: oversized record is refused before it reaches the disk
    #[test]
    fn refuses_oversized_records() {
        let cache = temp_cache("huge");
        let big = "x".repeat(MAX_ENTRY_BYTES + 1);
        let error = cache
            .store_vulnerability("OSV-BIG", "u", &big, 1)
            .unwrap_err();
        assert!(matches!(error, CacheError::TooLarge { .. }));
    }

    #[test]
    fn ages_and_freshness_flags() {
        let manifest = Manifest {
            source: "osv".to_string(),
            url: None,
            fetched_at_unix: 1_000,
            sha256: String::new(),
            size: 0,
        };
        assert!(!manifest.is_stale(1_000 + 10, 60));
        assert!(manifest.is_stale(1_000 + 61, 60));
        assert_eq!(manifest.age_seconds(1_500), 500);
    }

    // The newest record must be chosen by timestamp, not by file-name order:
    // "…-999.json" sorts after "…-1000.json" lexicographically.
    #[test]
    fn newest_record_is_chosen_by_timestamp() {
        let cache = temp_cache("order");
        cache
            .store_record("osv", "OSV-1", None, "old", 999)
            .unwrap();
        cache
            .store_record("osv", "OSV-1", None, "new", 1000)
            .unwrap();
        let (body, manifest) = cache.load_latest("osv", "OSV-1").unwrap().unwrap();
        assert_eq!(manifest.fetched_at_unix, 1000);
        assert_eq!(body, "new");
    }

    // A key that is a prefix of another key must not pick up the other record.
    #[test]
    fn keys_do_not_collide_by_prefix() {
        let cache = temp_cache("prefix");
        cache
            .store_record("osv", "CVE-2024-1234-1", None, "other", 10)
            .unwrap();
        cache
            .store_record("osv", "CVE-2024-1234", None, "mine", 20)
            .unwrap();
        let (body, _) = cache.load_latest("osv", "CVE-2024-1234").unwrap().unwrap();
        assert_eq!(body, "mine");
    }

    // Index entries carry package names and versions; the file name must not.
    #[test]
    fn cache_file_names_do_not_reveal_the_key() {
        let root =
            std::env::temp_dir().join(format!("mendicant-cache-opaque-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cache = Cache::new(&root);
        cache
            .store_record("index", "Debian:12::bash::5.2.15-2+b2", None, "[]", 7)
            .unwrap();
        let names: Vec<String> = fs::read_dir(root.join("index"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert!(!names.is_empty(), "cache entry written");
        assert!(
            names
                .iter()
                .all(|name| !name.contains("bash") && !name.contains("Debian")),
            "file names leak the package: {names:?}"
        );
    }

    #[test]
    fn newer_record_wins_and_old_one_is_kept() {
        let cache = temp_cache("versions");
        cache.store_vulnerability("OSV-X", "u", "v1", 100).unwrap();
        cache.store_vulnerability("OSV-X", "u", "v2", 200).unwrap();
        let (body, manifest) = cache.load_latest("osv", "OSV-X").unwrap().unwrap();
        assert_eq!(body, "v2");
        assert_eq!(manifest.fetched_at_unix, 200);
        let count = std::fs::read_dir(entry_dir(&cache.vuln_dir()))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().to_string_lossy().ends_with("manifest.json"))
            .count();
        assert_eq!(count, 2, "the previous revision must not be deleted");
    }

    fn entry_dir(dir: &Path) -> PathBuf {
        dir.to_path_buf()
    }
}
