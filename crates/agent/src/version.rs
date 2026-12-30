//! Version ordering for dpkg and rpm packages.
//!
//! Neither distribution uses semantic versioning, so a semver crate would
//! produce wrong answers for epochs, `~`, `+` and distribution revisions. The
//! two algorithms below follow the published rules:
//!
//! * dpkg: Debian Policy 5.6.12 ("Version"), `verrevcmp` over upstream version
//!   and Debian revision.
//! * rpm: lib/rpmvercmp.c, the rules documented for RPM 4.x, including `~`
//!   (pre-release) and `^` (post-release snapshot) markers.
//!
//! Both are pure functions over strings and are covered by the property tests
//! T-01 and T-02.

use std::cmp::Ordering;

/// Parsed dpkg version: `[epoch:]upstream[-revision]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpkgVersion {
    pub epoch: u64,
    pub upstream: String,
    pub revision: Option<String>,
}

impl DpkgVersion {
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let (epoch, rest) = match text.split_once(':') {
            Some((epoch, rest)) => match epoch.parse::<u64>() {
                Ok(value) => (value, rest),
                Err(_) => return None,
            },
            None => (0, text),
        };
        if rest.is_empty() {
            return None;
        }
        // dpkg splits at the last hyphen; no hyphen means no revision.
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((upstream, revision)) if !upstream.is_empty() && !revision.is_empty() => {
                (upstream, Some(revision.to_string()))
            }
            _ => (rest, None),
        };
        Some(Self {
            epoch,
            upstream: upstream.to_string(),
            revision,
        })
    }
}

impl Ord for DpkgVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| verrevcmp(self.upstream.as_bytes(), other.upstream.as_bytes()))
            .then_with(|| {
                // A missing revision is the empty string, not "smaller than any
                // revision": dpkg treats "1.0" and "1.0-0" as equal because
                // verrevcmp ignores leading zeros. Comparing None/Some directly
                // produced a wrong verdict for an introduced="1.0-0" range.
                verrevcmp(
                    self.revision.as_deref().unwrap_or("").as_bytes(),
                    other.revision.as_deref().unwrap_or("").as_bytes(),
                )
            })
    }
}

impl PartialOrd for DpkgVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Character weight used by dpkg's `verrevcmp`.
fn order(byte: u8) -> i32 {
    if byte.is_ascii_digit() {
        0
    } else if byte.is_ascii_alphabetic() {
        i32::from(byte)
    } else if byte == b'~' {
        // sorts before everything, including the end of the string
        -1
    } else {
        i32::from(byte) + 256
    }
}

/// Debian Policy 5.6.12 comparison of two version fragments.
fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);

    while i < a.len() || j < b.len() {
        // non-digit prefix, compared byte by byte through `order`
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = if i < a.len() { order(a[i]) } else { 0 };
            let bc = if j < b.len() { order(b[j]) } else { 0 };
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }

        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }

        let mut first_difference = 0i32;
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_difference == 0 {
                first_difference = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater; // longer numeric run wins
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_difference != 0 {
            return first_difference.cmp(&0);
        }
    }
    Ordering::Equal
}

/// Compare two dpkg version strings. Unparseable input compares as `None`.
pub fn compare_dpkg(a: &str, b: &str) -> Option<Ordering> {
    Some(DpkgVersion::parse(a)?.cmp(&DpkgVersion::parse(b)?))
}

/// Compare two rpm version fragments (`version` or `release`).
///
/// Follows rpm's segment rules: `~` sorts before everything, `^` sorts after
/// the end of the other string, numeric segments compare numerically and are
/// newer than alphabetic segments.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);

    loop {
        // skip separators, but never skip a tilde or caret
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }

        let a_tilde = i < a.len() && a[i] == b'~';
        let b_tilde = j < b.len() && b[j] == b'~';
        if a_tilde || b_tilde {
            if !a_tilde {
                return Ordering::Greater;
            }
            if !b_tilde {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        let a_caret = i < a.len() && a[i] == b'^';
        let b_caret = j < b.len() && b[j] == b'^';
        if a_caret || b_caret {
            // rpm orders '^' between "end of string" and every other character:
            // "1.0" < "1.0^2024", but "1.0^git1" < "1.0.1". Verified against
            // rpm 4.16's own rpm.vercmp for all three cases.
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if a_caret && !b_caret {
                return Ordering::Less;
            }
            if b_caret && !a_caret {
                return Ordering::Greater;
            }
            i += 1;
            j += 1;
            continue;
        }

        if i >= a.len() || j >= b.len() {
            break;
        }

        let numeric = a[i].is_ascii_digit();
        let (mut start_a, mut start_b) = (i, j);
        if numeric {
            while start_a < a.len() && a[start_a].is_ascii_digit() {
                start_a += 1;
            }
            while start_b < b.len() && b[start_b].is_ascii_digit() {
                start_b += 1;
            }
        } else {
            while start_a < a.len() && a[start_a].is_ascii_alphabetic() {
                start_a += 1;
            }
            while start_b < b.len() && b[start_b].is_ascii_alphabetic() {
                start_b += 1;
            }
        }

        let segment_a = &a[i..start_a];
        let segment_b = &b[j..start_b];

        // segments of different kind: numeric is newer than alphabetic
        if segment_b.is_empty() {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        if segment_a.is_empty() {
            return if numeric {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }

        if numeric {
            let trimmed_a: &[u8] = {
                let mut k = 0;
                while k + 1 < segment_a.len() && segment_a[k] == b'0' {
                    k += 1;
                }
                &segment_a[k..]
            };
            let trimmed_b: &[u8] = {
                let mut k = 0;
                while k + 1 < segment_b.len() && segment_b[k] == b'0' {
                    k += 1;
                }
                &segment_b[k..]
            };
            if trimmed_a.len() != trimmed_b.len() {
                return trimmed_a.len().cmp(&trimmed_b.len());
            }
            if trimmed_a != trimmed_b {
                return trimmed_a.cmp(trimmed_b);
            }
        } else if segment_a != segment_b {
            return segment_a.cmp(segment_b);
        }

        i = start_a;
        j = start_b;
    }

    // one side exhausted: the longer one is newer, equal length means equal
    let remaining_a = i < a.len();
    let remaining_b = j < b.len();
    match (remaining_a, remaining_b) {
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        _ => Ordering::Equal,
    }
}

/// Parsed rpm version: `[epoch:]version[-release]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmVersion {
    pub epoch: u64,
    pub version: String,
    pub release: Option<String>,
}

impl RpmVersion {
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let (epoch, rest) = match text.split_once(':') {
            Some((epoch, rest)) => (epoch.parse::<u64>().ok()?, rest),
            None => (0, text),
        };
        if rest.is_empty() {
            return None;
        }
        let (version, release) = match rest.rsplit_once('-') {
            Some((version, release)) if !version.is_empty() && !release.is_empty() => {
                (version, Some(release.to_string()))
            }
            _ => (rest, None),
        };
        Some(Self {
            epoch,
            version: version.to_string(),
            release,
        })
    }
}

impl Ord for RpmVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| rpmvercmp(&self.version, &other.version))
            .then_with(|| match (&self.release, &other.release) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(a), Some(b)) => rpmvercmp(a, b),
            })
    }
}

impl PartialOrd for RpmVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare two rpm version strings. Unparseable input compares as `None`.
pub fn compare_rpm(a: &str, b: &str) -> Option<Ordering> {
    Some(RpmVersion::parse(a)?.cmp(&RpmVersion::parse(b)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    // T-01: dpkg ordering
    #[test]
    fn dpkg_epoch_dominates() {
        assert_eq!(compare_dpkg("1:1.0-1", "2.0-1"), Some(Ordering::Greater));
        assert_eq!(compare_dpkg("1:1.0-1", "1:1.0-1"), Some(Ordering::Equal));
        assert_eq!(compare_dpkg("0:1.0", "1.0"), Some(Ordering::Equal));
    }

    #[test]
    fn dpkg_tilde_sorts_before_everything() {
        assert_eq!(compare_dpkg("1.0~rc1", "1.0"), Some(Ordering::Less));
        assert_eq!(compare_dpkg("1.0~rc1", "1.0~rc2"), Some(Ordering::Less));
        assert_eq!(compare_dpkg("1.0~~", "1.0~"), Some(Ordering::Less));
    }

    #[test]
    fn dpkg_plus_and_revision_order() {
        assert_eq!(compare_dpkg("1.0+deb1", "1.0"), Some(Ordering::Greater));
        assert_eq!(compare_dpkg("1.0-1+b1", "1.0-1"), Some(Ordering::Greater));
        assert_eq!(
            compare_dpkg("5.2.15-2+b2", "5.2.15-3"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_dpkg("2.36-9+deb12u4", "2.36-9"),
            Some(Ordering::Greater)
        );
    }

    #[test]
    fn dpkg_numeric_runs_compare_numerically() {
        assert_eq!(compare_dpkg("1.10", "1.9"), Some(Ordering::Greater));
        assert_eq!(compare_dpkg("1.0", "1.00"), Some(Ordering::Equal));
        assert_eq!(compare_dpkg("9.1-1", "9.10-1"), Some(Ordering::Less));
    }

    #[test]
    fn dpkg_letters_and_punctuation_are_newer_than_the_end() {
        // Verified against dpkg 1.23 (`dpkg --compare-versions`):
        // 1.0a > 1.0 and 1.0-a > 1.0, because a letter weights more than the
        // empty remainder and a hyphen introduces a revision.
        assert_eq!(compare_dpkg("1.0a", "1.0"), Some(Ordering::Greater));
        assert_eq!(compare_dpkg("1.0-a", "1.0"), Some(Ordering::Greater));
        assert_eq!(compare_dpkg("1.0~a", "1.0"), Some(Ordering::Less));
    }

    // Verified against dpkg 1.23 (`dpkg --compare-versions`): "1.0" and "1.0-0"
    // are equal, because a missing revision compares as the empty string and
    // leading zeros are ignored. The previous None/Some ordering made "1.0"
    // strictly smaller, which turned an introduced="1.0-0" range into a
    // wrong "not_affected".
    #[test]
    fn dpkg_missing_revision_equals_zero_revision() {
        assert_eq!(compare_dpkg("1.0", "1.0-0"), Some(Ordering::Equal));
        assert_eq!(compare_dpkg("1.0-0", "1.0"), Some(Ordering::Equal));
        assert_eq!(compare_dpkg("1.0-0", "1.0-1"), Some(Ordering::Less));
        assert_eq!(compare_dpkg("1.0", "1.0-1"), Some(Ordering::Less));
    }

    #[test]
    fn dpkg_rejects_unparseable_input() {
        assert_eq!(compare_dpkg("", "1.0"), None);
        assert_eq!(
            compare_dpkg("not-a-version", "1.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_dpkg("x:1.0", "1.0"), None);
    }

    // T-02: rpm ordering
    #[test]
    fn rpm_epoch_and_release_order() {
        assert_eq!(compare_rpm("2:1.0-1", "1:2.0-1"), Some(Ordering::Greater));
        assert_eq!(
            compare_rpm("1.0-1.el9_9", "1.0-1.el9_8"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_rpm("5.1.8-9.el9", "5.1.8-9.el9"),
            Some(Ordering::Equal)
        );
    }

    #[test]
    fn rpm_tilde_is_older_and_caret_is_newer() {
        // Verified against rpm 4.16 (rpm.vercmp): 1.0~rc1 < 1.0 < 1.0^20240101,
        // but 1.0^git1 < 1.0.1 because the caret is skipped when both sides continue.
        assert_eq!(compare_rpm("1.0~rc1", "1.0"), Some(Ordering::Less));
        assert_eq!(compare_rpm("1.0^20240101", "1.0"), Some(Ordering::Greater));
        assert_eq!(compare_rpm("1.0^git1", "1.0.1"), Some(Ordering::Less));
    }

    #[test]
    fn rpm_numeric_segments_beat_alpha() {
        assert_eq!(rpmvercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("10", "9"), Ordering::Greater);
        assert_eq!(rpmvercmp("0010", "10"), Ordering::Equal);
    }

    #[test]
    fn rpm_rejects_unparseable_epoch() {
        assert_eq!(compare_rpm("x:1.0", "1.0"), None);
        assert_eq!(compare_rpm("", "1.0"), None);
    }
}
