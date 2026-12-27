//! Semantic version parsing and comparison (`major.minor.patch`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Parsed three-part version `(major, minor, patch)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Version(pub u32, pub u32, pub u32);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Parse a version string such as `"v1.2.3"`, `"1.2.3"`, `"1.2.3-rc1"`, or `"1.2.3+build"`.
///
/// Tolerant of a leading `v`/`V` and `-prerelease`/`+build` suffixes, and missing minor/patch
/// parts default to `0`. Present parts that are non-numeric or extra dot-separated segments
/// beyond three are rejected.
pub fn parse_ver(raw: &str) -> Option<Version> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = stripped.split(['-', '+']).next().unwrap_or(stripped);
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    let patch: u32 = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version(major, minor, patch))
}

/// Returns `true` when both strings parse as versions and `latest > current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse_ver(latest), parse_ver(current)), (Some(l), Some(c)) if l > c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_prefixed_versions() {
        assert_eq!(parse_ver("1.2.3"), Some(Version(1, 2, 3)));
        assert_eq!(parse_ver("v1.2.3"), Some(Version(1, 2, 3)));
        assert_eq!(parse_ver("V10.0.2"), Some(Version(10, 0, 2)));
        assert_eq!(parse_ver("  v2.4.9  "), Some(Version(2, 4, 9)));
        assert_eq!(parse_ver("1.2.3-rc1"), Some(Version(1, 2, 3)));
        assert_eq!(parse_ver("1.2.3+build.42"), Some(Version(1, 2, 3)));
        assert_eq!(parse_ver("3.1"), Some(Version(3, 1, 0)));
        assert_eq!(parse_ver("4"), Some(Version(4, 0, 0)));
        assert_eq!(Version(1, 2, 3).to_string(), "1.2.3");
    }

    #[test]
    fn rejects_invalid_versions() {
        assert_eq!(parse_ver(""), None);
        assert_eq!(parse_ver("latest"), None);
        assert_eq!(parse_ver("1.x.3"), None);
        assert_eq!(parse_ver("1.2.beta"), None);
        assert_eq!(parse_ver("1.2."), None);
        assert_eq!(parse_ver("1..3"), None);
        assert_eq!(parse_ver("1.2.3.4"), None);
        assert_eq!(parse_ver("v"), None);
    }

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(is_newer("1.2.3", "1.2.2"));
        assert!(!is_newer("1.2.3", "1.2.3"));
        assert!(!is_newer("1.2.3-rc1", "1.2.3"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("latest", "0.1.0"));
        assert!(!is_newer("1.2.3.4", "0.1.0"));
    }
}
