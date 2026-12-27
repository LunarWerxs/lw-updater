//! Repository configuration, strict origin-locked URL validation, native architecture
//! detection, and GitHub `/releases/latest` asset resolution.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::https_get;
use crate::semver::parse_ver;

/// Maximum JSON response size from GitHub `/releases/latest`.
pub const MAX_META_BYTES: usize = 512 * 1024;
/// Default timeout for metadata and signature fetches (seconds).
pub const META_TIMEOUT_SECS: u64 = 20;

/// Static configuration describing a LunarWerx GitHub-hosted desktop app.
#[derive(Debug, Clone, Copy)]
pub struct RepoConfig {
    /// GitHub organization or user (e.g. `"LunarWerxs"`).
    pub owner: &'static str,
    /// GitHub repository name (e.g. `"ThatOneFile"`).
    pub repo: &'static str,
    /// Filename prefix for release assets (e.g. `"ThatOneFile"`, `"SageThumbs2K-Setup"`).
    pub asset_prefix: &'static str,
    /// Trusted Ed25519 public keys. A signature passes if ANY key in this ring verifies it.
    pub signing_keys: &'static [[u8; 32]],
    /// Optional HKLM uninstall registry subkey for `PendingFileRenameOperations` checks.
    pub uninstall_key: Option<&'static str>,
    /// Mutex name used for `Local\<mutex_name>` cross-process install locking.
    pub mutex_name: &'static str,
    /// Only when `signing_keys` is empty, allow unsigned releases (still requires SHA-256).
    /// When `signing_keys` is non-empty, valid Ed25519 `.sig` verification is ALWAYS mandatory.
    pub allow_unsigned_when_no_keys: bool,
}

impl RepoConfig {
    /// GitHub API URL for the latest published release.
    pub fn releases_api_url(&self) -> String {
        format!(
            "https://api.github.com/repos/{}/{}/releases/latest",
            self.owner, self.repo
        )
    }

    /// Human-readable GitHub releases page URL.
    pub fn releases_page_url(&self) -> String {
        format!("https://github.com/{}/{}/releases", self.owner, self.repo)
    }

    /// Required download path prefix on `github.com`.
    pub fn release_download_prefix(&self) -> String {
        format!("/{}/{}/releases/download/", self.owner, self.repo)
    }

    /// Returns `true` when unsigned releases are explicitly permitted (no keys configured AND opted in).
    pub fn unsigned_allowed(&self) -> bool {
        self.signing_keys.is_empty() && self.allow_unsigned_when_no_keys
    }
}

/// Verified metadata for a single release binary/installer asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    /// Mandatory lowercase 64-char hex SHA-256 digest from GitHub asset metadata.
    pub sha256: String,
    /// Origin-locked URL of the sibling `<name>.sig` detached Ed25519 signature asset.
    pub sig_url: Option<String>,
}

/// Parsed latest release version and matching platform asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    /// Normalized `major.minor.patch` tag string (without leading `v`).
    pub version: String,
    pub asset: ReleaseAsset,
}

/// Strictly locks downloads to `https://github.com/{owner}/{repo}/releases/download/...`.
///
/// Rejects non-HTTPS schemes, foreign hosts, userinfo (`@`), backslashes, and `..` traversal.
pub fn on_release_path(cfg: &RepoConfig, url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let Some((host, path_and_query)) = rest.split_once('/') else {
        return false;
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return false;
    }
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);
    if path.contains("..") || path.contains('@') || path.contains('\\') || path.contains('\0') {
        return false;
    }
    format!("/{path}").starts_with(&cfg.release_download_prefix())
}

/// Detect the **native** OS CPU architecture.
///
/// On Windows, calls `GetNativeSystemInfo` so an x64 binary running under emulation on ARM64
/// downloads the native ARM64 release instead of staying emulated.
#[cfg(windows)]
pub fn native_arch() -> &'static str {
    use windows::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is a valid, properly aligned out-parameter.
    unsafe {
        GetNativeSystemInfo(&mut info);
        arch_from_native(
            info.Anonymous.Anonymous.wProcessorArchitecture,
            std::env::consts::ARCH,
        )
    }
}

#[cfg(windows)]
fn arch_from_native(
    native: windows::Win32::System::SystemInformation::PROCESSOR_ARCHITECTURE,
    fallback: &'static str,
) -> &'static str {
    use windows::Win32::System::SystemInformation::{
        PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
    };
    match native {
        PROCESSOR_ARCHITECTURE_ARM64 => "aarch64",
        PROCESSOR_ARCHITECTURE_AMD64 => "x86_64",
        _ => fallback,
    }
}

#[cfg(not(windows))]
pub fn native_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Candidate asset names for `(prefix, ver, os, arch)` in preference order.
pub fn candidate_asset_names(prefix: &str, ver: &str, os: &str, arch: &str) -> Vec<String> {
    match (os, arch) {
        ("windows", "x86_64") => vec![
            format!("{prefix}-Setup-{ver}.exe"),
            format!("{prefix}-win-x64-{ver}.exe"),
            format!("{prefix}-{ver}.exe"),
            format!("{prefix}.exe"),
        ],
        ("windows", "aarch64") => vec![
            format!("{prefix}-Setup-{ver}-arm64.exe"),
            format!("{prefix}-win-arm64-{ver}.exe"),
            format!("{prefix}-{ver}-arm64.exe"),
            format!("{prefix}-arm64.exe"),
        ],
        ("macos", "aarch64") => vec![
            format!("{prefix}-macos-arm64-{ver}.tar.gz"),
            format!("{prefix}-macos-universal-{ver}.app.tar.gz"),
        ],
        ("macos", "x86_64") => vec![
            format!("{prefix}-macos-x64-{ver}.tar.gz"),
            format!("{prefix}-macos-universal-{ver}.app.tar.gz"),
        ],
        ("linux", "x86_64") => vec![format!("{prefix}-linux-x64-{ver}.tar.gz")],
        ("linux", "aarch64") => vec![format!("{prefix}-linux-arm64-{ver}.tar.gz")],
        _ => Vec::new(),
    }
}

/// Pure parser for GitHub's `/releases/latest` JSON payload for an explicit `(os, arch)`.
pub fn release_from_json_for_target(
    cfg: &RepoConfig,
    json: &Value,
    os: &str,
    arch: &str,
) -> Option<ReleaseInfo> {
    let raw_tag = json.get("tag_name")?.as_str()?;
    let ver = parse_ver(raw_tag)?;
    let tag = ver.to_string();
    let assets = json.get("assets")?.as_array()?;

    for candidate in candidate_asset_names(cfg.asset_prefix, &tag, os, arch) {
        if let Some(asset) = extract_asset(cfg, assets, &candidate) {
            return Some(ReleaseInfo {
                version: tag,
                asset,
            });
        }
    }
    None
}

fn extract_asset(cfg: &RepoConfig, assets: &[Value], expected_name: &str) -> Option<ReleaseAsset> {
    let entry = assets.iter().find(|a| {
        a.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(expected_name))
    })?;
    let name = entry.get("name")?.as_str()?.to_string();
    let url = entry.get("browser_download_url")?.as_str()?.to_string();
    if !on_release_path(cfg, &url) {
        return None;
    }
    let size = entry.get("size").and_then(Value::as_u64).unwrap_or(0);
    let sha256 = entry
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(str::to_ascii_lowercase)
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))?;

    let sig_name = format!("{name}.sig");
    let sig_url = assets.iter().find_map(|a| {
        a.get("name")
            .and_then(Value::as_str)
            .filter(|n| n.eq_ignore_ascii_case(&sig_name))
            .and_then(|_| a.get("browser_download_url"))
            .and_then(Value::as_str)
            .filter(|u| on_release_path(cfg, u))
            .map(str::to_string)
    });

    Some(ReleaseAsset {
        name,
        url,
        size,
        sha256,
        sig_url,
    })
}

/// Fetch and parse the latest GitHub release for the current OS and native architecture.
pub fn fetch_latest_release(cfg: &RepoConfig, current_ver: &str) -> Result<ReleaseInfo, String> {
    let user_agent = format!("{}/{}", cfg.repo, current_ver);
    let bytes = https_get(
        &cfg.releases_api_url(),
        &user_agent,
        true,
        MAX_META_BYTES,
        META_TIMEOUT_SECS,
    )?;
    let json: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid release JSON: {e}"))?;
    release_from_json_for_target(cfg, &json, std::env::consts::OS, native_arch()).ok_or_else(|| {
        "no matching release asset with a valid sha256 digest found for this platform".to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_CFG: RepoConfig = RepoConfig {
        owner: "LunarWerxs",
        repo: "TestApp",
        asset_prefix: "TestApp",
        signing_keys: &[[1u8; 32]],
        uninstall_key: None,
        mutex_name: "TestApp-update",
        allow_unsigned_when_no_keys: false,
    };

    fn valid_sha() -> String {
        format!("sha256:{}", "AB".repeat(32))
    }

    #[test]
    fn enforces_strict_origin_lock() {
        assert!(on_release_path(
            &TEST_CFG,
            "https://github.com/LunarWerxs/TestApp/releases/download/v1.2.3/TestApp.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "http://github.com/LunarWerxs/TestApp/releases/download/v1.2.3/TestApp.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "https://evil.example/LunarWerxs/TestApp/releases/download/v1.2.3/TestApp.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "https://github.com/OtherOrg/TestApp/releases/download/v1.2.3/TestApp.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "https://github.com/LunarWerxs/TestApp/releases/download/../evil/TestApp.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "https://github.com/LunarWerxs/TestApp/releases/download/v1.2.3/a@b.exe"
        ));
        assert!(!on_release_path(
            &TEST_CFG,
            "https://github.com/LunarWerxs/TestApp/releases/download/v1.2.3\\evil.exe"
        ));
    }

    #[test]
    fn matches_arch_specific_assets_and_requires_sha256() {
        let base = "https://github.com/LunarWerxs/TestApp/releases/download/v2.0.0";
        let payload = json!({
            "tag_name": "v2.0.0",
            "assets": [
                {
                    "name": "TestApp-Setup-2.0.0.exe",
                    "size": 1000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-Setup-2.0.0.exe")
                },
                {
                    "name": "TestApp-Setup-2.0.0.exe.sig",
                    "browser_download_url": format!("{base}/TestApp-Setup-2.0.0.exe.sig")
                },
                {
                    "name": "TestApp-Setup-2.0.0-arm64.exe",
                    "size": 950,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-Setup-2.0.0-arm64.exe")
                }
            ]
        });

        let x64 = release_from_json_for_target(&TEST_CFG, &payload, "windows", "x86_64").unwrap();
        assert_eq!(x64.version, "2.0.0");
        assert_eq!(x64.asset.name, "TestApp-Setup-2.0.0.exe");
        assert_eq!(x64.asset.sha256, "ab".repeat(32));
        assert!(x64.asset.sig_url.is_some());

        let arm64 =
            release_from_json_for_target(&TEST_CFG, &payload, "windows", "aarch64").unwrap();
        assert_eq!(arm64.asset.name, "TestApp-Setup-2.0.0-arm64.exe");
        assert!(arm64.asset.sig_url.is_none());

        // Missing/invalid sha256 must be rejected.
        let bad_digest = json!({
            "tag_name": "v2.0.0",
            "assets": [
                {
                    "name": "TestApp-Setup-2.0.0.exe",
                    "size": 1000,
                    "digest": "sha256:short",
                    "browser_download_url": format!("{base}/TestApp-Setup-2.0.0.exe")
                }
            ]
        });
        assert!(release_from_json_for_target(&TEST_CFG, &bad_digest, "windows", "x86_64").is_none());

        // Foreign sig URL is dropped (treated as unsigned).
        let foreign_sig = json!({
            "tag_name": "v2.0.0",
            "assets": [
                {
                    "name": "TestApp-Setup-2.0.0.exe",
                    "size": 1000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-Setup-2.0.0.exe")
                },
                {
                    "name": "TestApp-Setup-2.0.0.exe.sig",
                    "browser_download_url": "https://evil.example/TestApp-Setup-2.0.0.exe.sig"
                }
            ]
        });
        let info =
            release_from_json_for_target(&TEST_CFG, &foreign_sig, "windows", "x86_64").unwrap();
        assert!(info.asset.sig_url.is_none());
    }

    #[test]
    fn matches_standalone_and_win_target_asset_names() {
        let base = "https://github.com/LunarWerxs/TestApp/releases/download/v1.5.0";
        let payload = json!({
            "tag_name": "v1.5.0",
            "assets": [
                {
                    "name": "TestApp-win-arm64-1.5.0.exe",
                    "size": 500,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-win-arm64-1.5.0.exe")
                }
            ]
        });
        let info =
            release_from_json_for_target(&TEST_CFG, &payload, "windows", "aarch64").unwrap();
        assert_eq!(info.asset.name, "TestApp-win-arm64-1.5.0.exe");
    }

    #[cfg(windows)]
    #[test]
    fn x64_process_on_arm64_host_selects_arm64() {
        use windows::Win32::System::SystemInformation::{
            PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
        };
        assert_eq!(arch_from_native(PROCESSOR_ARCHITECTURE_ARM64, "x86_64"), "aarch64");
        assert_eq!(arch_from_native(PROCESSOR_ARCHITECTURE_AMD64, "x86_64"), "x86_64");
    }
}
