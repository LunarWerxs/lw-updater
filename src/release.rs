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

fn strip_prefix_ignore_ascii_case<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if s.len() < prefix.len() {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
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
    strip_prefix_ignore_ascii_case(path.as_bytes(), cfg.owner.as_bytes())
        .and_then(|r| strip_prefix_ignore_ascii_case(r, b"/"))
        .and_then(|r| strip_prefix_ignore_ascii_case(r, cfg.repo.as_bytes()))
        .and_then(|r| strip_prefix_ignore_ascii_case(r, b"/releases/download/"))
        .is_some()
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

/// Kind of release asset expected by the caller's [`crate::ApplyMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    /// Elevated installer executable (`{prefix}-Setup-{ver}[-arm64].exe`).
    Setup,
    /// Standalone executable for in-place `SelfSwap` (never `*-Setup-*`, never `.tar.gz`).
    Standalone,
}

/// Candidate asset names for `(prefix, ver, os, arch, kind)` in preference order.
pub fn candidate_asset_names_for_kind(
    prefix: &str,
    ver: &str,
    os: &str,
    arch: &str,
    kind: AssetKind,
) -> Vec<String> {
    match (kind, os, arch) {
        (AssetKind::Setup, "windows", "x86_64") => vec![format!("{prefix}-Setup-{ver}.exe")],
        (AssetKind::Setup, "windows", "aarch64") => {
            vec![format!("{prefix}-Setup-{ver}-arm64.exe")]
        }
        (AssetKind::Standalone, "windows", "x86_64") => vec![
            format!("{prefix}-win-x64-{ver}.exe"),
            format!("{prefix}-{ver}.exe"),
            format!("{prefix}.exe"),
        ],
        (AssetKind::Standalone, "windows", "aarch64") => vec![
            format!("{prefix}-win-arm64-{ver}.exe"),
            format!("{prefix}-{ver}-arm64.exe"),
            format!("{prefix}-arm64.exe"),
        ],
        // Non-Windows archives (.tar.gz) are not extracted by SelfSwap yet, and ElevatedSetup
        // is Windows-only.
        _ => Vec::new(),
    }
}

/// Candidate asset names for `(prefix, ver, os, arch)` across both setup and standalone kinds
/// (used for read-only update availability checks when no specific `ApplyMode` is chosen).
pub fn candidate_asset_names(prefix: &str, ver: &str, os: &str, arch: &str) -> Vec<String> {
    let mut out = candidate_asset_names_for_kind(prefix, ver, os, arch, AssetKind::Setup);
    out.extend(candidate_asset_names_for_kind(
        prefix,
        ver,
        os,
        arch,
        AssetKind::Standalone,
    ));
    out
}

/// Pure parser for GitHub's `/releases/latest` JSON payload for an explicit `(os, arch, kind)`.
pub fn release_from_json_for_kind(
    cfg: &RepoConfig,
    json: &Value,
    os: &str,
    arch: &str,
    kind: AssetKind,
) -> Option<ReleaseInfo> {
    let raw_tag = json.get("tag_name")?.as_str()?;
    let ver = parse_ver(raw_tag)?;
    let tag = ver.to_string();
    let assets = json.get("assets")?.as_array()?;

    for candidate in candidate_asset_names_for_kind(cfg.asset_prefix, &tag, os, arch, kind) {
        if let Some(asset) = extract_asset(cfg, assets, &candidate) {
            return Some(ReleaseInfo {
                version: tag,
                asset,
            });
        }
    }
    None
}

/// Pure parser for GitHub's `/releases/latest` JSON payload for an explicit `(os, arch)`.
pub fn release_from_json_for_target(
    cfg: &RepoConfig,
    json: &Value,
    os: &str,
    arch: &str,
) -> Option<ReleaseInfo> {
    release_from_json_for_kind(cfg, json, os, arch, AssetKind::Setup)
        .or_else(|| release_from_json_for_kind(cfg, json, os, arch, AssetKind::Standalone))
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

/// GitHub's answer about the latest release.
pub fn fetch_latest_json(cfg: &RepoConfig, current_ver: &str) -> Result<Value, String> {
    let user_agent = format!("{}/{}", cfg.repo, current_ver);
    let bytes = https_get(
        &cfg.releases_api_url(),
        &user_agent,
        true,
        MAX_META_BYTES,
        META_TIMEOUT_SECS,
    )?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid release JSON: {e}"))
}

/// Fetch and parse the latest GitHub release for the current OS, native architecture, and
/// explicit [`AssetKind`].
pub fn fetch_latest_release_for_kind(
    cfg: &RepoConfig,
    current_ver: &str,
    kind: AssetKind,
) -> Result<ReleaseInfo, String> {
    let json = fetch_latest_json(cfg, current_ver)?;
    release_from_json_for_kind(cfg, &json, std::env::consts::OS, native_arch(), kind).ok_or_else(
        || {
            let what = match kind {
                AssetKind::Setup => "installer",
                AssetKind::Standalone => "standalone binary",
            };
            format!("no matching {what} asset with a valid sha256 digest found for this platform")
        },
    )
}

/// Fetch and parse the latest GitHub release for the current OS and native architecture.
pub fn fetch_latest_release(cfg: &RepoConfig, current_ver: &str) -> Result<ReleaseInfo, String> {
    let json = fetch_latest_json(cfg, current_ver)?;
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
        assert!(on_release_path(
            &TEST_CFG,
            "https://github.com/lunarwerxs/testapp/releases/download/v1.2.3/TestApp.exe"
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
        assert!(
            release_from_json_for_target(&TEST_CFG, &bad_digest, "windows", "x86_64").is_none()
        );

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
        let info = release_from_json_for_target(&TEST_CFG, &payload, "windows", "aarch64").unwrap();
        assert_eq!(info.asset.name, "TestApp-win-arm64-1.5.0.exe");
    }

    #[test]
    fn selects_strict_asset_kind_for_mode() {
        let base = "https://github.com/LunarWerxs/TestApp/releases/download/v2.1.0";
        let both = json!({
            "tag_name": "v2.1.0",
            "assets": [
                {
                    "name": "TestApp-Setup-2.1.0.exe",
                    "size": 2000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-Setup-2.1.0.exe")
                },
                {
                    "name": "TestApp-win-x64-2.1.0.exe",
                    "size": 1000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-win-x64-2.1.0.exe")
                },
                {
                    "name": "TestApp-linux-x64-2.1.0.tar.gz",
                    "size": 900,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-linux-x64-2.1.0.tar.gz")
                }
            ]
        });

        // SelfSwap must pick standalone, never Setup.
        let standalone = release_from_json_for_kind(
            &TEST_CFG,
            &both,
            "windows",
            "x86_64",
            AssetKind::Standalone,
        )
        .unwrap();
        assert_eq!(standalone.asset.name, "TestApp-win-x64-2.1.0.exe");

        // ElevatedSetup must pick Setup, never standalone.
        let setup =
            release_from_json_for_kind(&TEST_CFG, &both, "windows", "x86_64", AssetKind::Setup)
                .unwrap();
        assert_eq!(setup.asset.name, "TestApp-Setup-2.1.0.exe");

        // SelfSwap must never download Setup when no standalone exists.
        let setup_only = json!({
            "tag_name": "v2.1.0",
            "assets": [
                {
                    "name": "TestApp-Setup-2.1.0.exe",
                    "size": 2000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-Setup-2.1.0.exe")
                }
            ]
        });
        assert!(
            release_from_json_for_kind(
                &TEST_CFG,
                &setup_only,
                "windows",
                "x86_64",
                AssetKind::Standalone
            )
            .is_none()
        );

        // ElevatedSetup must never run standalone exe when no Setup exists.
        let standalone_only = json!({
            "tag_name": "v2.1.0",
            "assets": [
                {
                    "name": "TestApp-win-x64-2.1.0.exe",
                    "size": 1000,
                    "digest": valid_sha(),
                    "browser_download_url": format!("{base}/TestApp-win-x64-2.1.0.exe")
                }
            ]
        });
        assert!(
            release_from_json_for_kind(
                &TEST_CFG,
                &standalone_only,
                "windows",
                "x86_64",
                AssetKind::Setup
            )
            .is_none()
        );

        // SelfSwap must never select raw .tar.gz archives on Linux/macOS.
        assert!(
            release_from_json_for_kind(&TEST_CFG, &both, "linux", "x86_64", AssetKind::Standalone)
                .is_none()
        );
    }

    #[cfg(windows)]
    #[test]
    fn x64_process_on_arm64_host_selects_arm64() {
        use windows::Win32::System::SystemInformation::{
            PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
        };
        assert_eq!(
            arch_from_native(PROCESSOR_ARCHITECTURE_ARM64, "x86_64"),
            "aarch64"
        );
        assert_eq!(
            arch_from_native(PROCESSOR_ARCHITECTURE_AMD64, "x86_64"),
            "x86_64"
        );
    }
}
