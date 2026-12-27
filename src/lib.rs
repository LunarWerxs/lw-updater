//! Shared hardened one-click auto-updater for LunarWerx Rust desktop apps.
//!
//! No local state or log files are written by this crate. Callers own any throttling,
//! check timestamps, or history in memory or SQLite.

pub mod apply;
pub mod daily;
pub mod http;
pub mod lock;
pub mod pending;
pub mod quiet;
pub mod release;
pub mod semver;
pub mod verify;

use serde::{Deserialize, Serialize};

pub use apply::{
    ApplyMode, DEFAULT_ELEVATED_FLAGS, LaunchFailure, can_write_install_dir, recommended_mode,
    relaunch_updated,
};
pub use lock::InstallLock;
pub use pending::{blocking_names, is_parked_image, multi_sz_entries, restart_blocker};
pub use quiet::{Companion, waiting_version};
pub use release::{
    AssetKind, ReleaseAsset, ReleaseInfo, RepoConfig, native_arch, on_release_path,
};
pub use semver::{Version, is_newer, parse_ver};
pub use verify::{
    StageError, VersionRefusal, check_version_binding, parse_sig_hex, pe_stamped_version,
    sha256_hex, verify_binary_bytes, verify_signature, verify_signature_any, write_locked_file,
};

/// Maximum downloaded `.sig` payload size (4 KiB; valid signatures are 128 hex chars).
const MAX_SIG_BYTES: usize = 4 * 1024;
/// Maximum downloaded binary/installer payload size (128 MiB).
const MAX_BINARY_BYTES: usize = 128 * 1024 * 1024;
/// Timeout for downloading the `.sig` asset (seconds).
const SIG_TIMEOUT_SECS: u64 = 15;
/// Timeout for downloading the release binary/installer (seconds).
const DOWNLOAD_TIMEOUT_SECS: u64 = 300;

/// Coarse progress event reported during `Updater::download_and_apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum UpdateProgress {
    Checking,
    Downloading { version: String, total_bytes: u64 },
    Verifying { version: String },
    Staging { version: String },
    Applying { version: String },
}

/// Result of `Updater::check_latest`, serializable for WebView REST routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate {
        current: String,
        latest: String,
    },
    Available {
        current: String,
        latest: String,
        asset_name: String,
        size: u64,
        signed: bool,
    },
    RestartPending {
        current: String,
    },
}

/// Structured updater error, serializable for WebView REST routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum UpdateError {
    Cancelled,
    RestartFirst,
    InProgress,
    Unverified(String),
    Blocked(String),
    Failed(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => write!(f, "update cancelled"),
            Self::RestartFirst => {
                write!(f, "Windows must restart to finish a previous update first")
            }
            Self::InProgress => write!(f, "another update is already in progress"),
            Self::Unverified(m) | Self::Blocked(m) | Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// Verify a downloaded `.sig` string against `signing_keys`, failing closed when
/// `require_sig` is `true` (including when `signing_keys` is empty).
pub(crate) fn verify_sig_payload(
    require_sig: bool,
    signing_keys: &[[u8; 32]],
    bytes: &[u8],
    sig_hex: &str,
) -> Result<(), UpdateError> {
    let sig_hex = sig_hex.trim();
    if parse_sig_hex(sig_hex).is_none() {
        return Err(UpdateError::Unverified(
            "downloaded signature is malformed (expected 128 hex chars)".to_string(),
        ));
    }
    if require_sig && !verify_signature_any(signing_keys, bytes, sig_hex) {
        return Err(UpdateError::Unverified(
            "Ed25519 signature verification failed".to_string(),
        ));
    }
    Ok(())
}

/// High-level hardened updater bound to a single [`RepoConfig`].
#[derive(Debug, Clone, Copy)]
pub struct Updater {
    cfg: RepoConfig,
}

impl Updater {
    /// Create a new updater for `cfg`.
    pub const fn new(cfg: RepoConfig) -> Self {
        Self { cfg }
    }

    /// Access the underlying [`RepoConfig`].
    pub const fn config(&self) -> &RepoConfig {
        &self.cfg
    }

    /// Returns `true` when Windows `PendingFileRenameOperations` blocks an elevated install
    /// for `cfg.uninstall_key`.
    pub fn restart_pending(&self) -> bool {
        pending::restart_pending(self.cfg.uninstall_key)
    }

    /// Check GitHub `/releases/latest` and compare against `current_ver`.
    pub fn check_latest(&self, current_ver: &str) -> Result<UpdateStatus, UpdateError> {
        if self.restart_pending() {
            return Ok(UpdateStatus::RestartPending {
                current: current_ver.to_string(),
            });
        }
        let info = release::fetch_latest_release(&self.cfg, current_ver)
            .map_err(UpdateError::Failed)?;
        if is_newer(&info.version, current_ver) {
            Ok(UpdateStatus::Available {
                current: current_ver.to_string(),
                latest: info.version,
                asset_name: info.asset.name,
                size: info.asset.size,
                signed: info.asset.sig_url.is_some(),
            })
        } else {
            Ok(UpdateStatus::UpToDate {
                current: current_ver.to_string(),
                latest: info.version,
            })
        }
    }

    /// Download, verify (SHA-256 + Ed25519 ring + PE version binding), stage read-only, and
    /// apply the latest release using `mode`.
    ///
    /// Returns `Ok(Some(version))` when an update was launched/applied, or `Ok(None)` when
    /// already up to date.
    ///
    /// For [`ApplyMode::ElevatedSetup`], on `Ok(Some(_))` both the read-only staging file lock
    /// and the cross-process install mutex are intentionally kept alive (`std::mem::forget`)
    /// until setup terminates this process, closing the TOCTOU window where Inno's `Setup.tmp`
    /// re-opens the installer by path.
    pub fn download_and_apply<F>(
        &self,
        current_ver: &str,
        mode: ApplyMode,
        mut on_progress: F,
    ) -> Result<Option<String>, UpdateError>
    where
        F: FnMut(UpdateProgress),
    {
        if matches!(mode, ApplyMode::ElevatedSetup { .. }) && self.restart_pending() {
            return Err(UpdateError::RestartFirst);
        }

        let Some(install_lock) = InstallLock::try_take(self.cfg.mutex_name) else {
            return Err(UpdateError::InProgress);
        };

        let stage_prefix = format!("{}-update", self.cfg.asset_prefix);
        verify::sweep_stale_files(&stage_prefix);

        on_progress(UpdateProgress::Checking);
        let asset_kind = match mode {
            ApplyMode::ElevatedSetup { .. } => AssetKind::Setup,
            ApplyMode::SelfSwap => AssetKind::Standalone,
        };
        let info = release::fetch_latest_release_for_kind(&self.cfg, current_ver, asset_kind)
            .map_err(UpdateError::Failed)?;
        if !is_newer(&info.version, current_ver) {
            return Ok(None);
        }

        let lower_name = info.asset.name.to_ascii_lowercase();
        if matches!(mode, ApplyMode::SelfSwap)
            && (lower_name.ends_with(".tar.gz") || lower_name.ends_with(".zip"))
        {
            return Err(UpdateError::Failed(
                "SelfSwap does not support archive releases; extract the binary first".to_string(),
            ));
        }

        on_progress(UpdateProgress::Downloading {
            version: info.version.clone(),
            total_bytes: info.asset.size,
        });
        let user_agent = format!("{}/{}", self.cfg.repo, current_ver);
        let bytes = self.download_checked(&info, &user_agent)?;
        let is_windows_exe = info.asset.name.to_ascii_lowercase().ends_with(".exe");
        on_progress(UpdateProgress::Verifying {
            version: info.version.clone(),
        });

        match mode {
            ApplyMode::ElevatedSetup { flags } => {
                on_progress(UpdateProgress::Staging {
                    version: info.version.clone(),
                });
                let (staged_path, staged_lock) = write_locked_file(
                    &stage_prefix,
                    &info.version,
                    &bytes,
                    &info.asset,
                    is_windows_exe,
                )
                .map_err(|e| UpdateError::Failed(e.to_string()))?;

                #[cfg(windows)]
                if let Err(refusal) = check_version_binding(
                    pe_stamped_version(&staged_path),
                    &info.version,
                    current_ver,
                ) {
                    drop(staged_lock);
                    let _ = std::fs::remove_file(&staged_path);
                    return Err(UpdateError::Unverified(refusal.to_string()));
                }

                on_progress(UpdateProgress::Applying {
                    version: info.version.clone(),
                });
                match apply::launch_elevated_setup(&staged_path, flags) {
                    Ok(()) => {
                        // Keep read-only lock and cross-process mutex held until setup kills us.
                        std::mem::forget(staged_lock);
                        std::mem::forget(install_lock);
                        Ok(Some(info.version))
                    }
                    Err(LaunchFailure::Cancelled) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Cancelled)
                    }
                    Err(LaunchFailure::NeedsAdmin) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Blocked(
                            "administrator permission is required to install this update"
                                .to_string(),
                        ))
                    }
                    Err(LaunchFailure::AvRemoved) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Blocked(
                            "antivirus removed or blocked the downloaded installer".to_string(),
                        ))
                    }
                    Err(LaunchFailure::Refused) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Blocked(
                            "Windows refused to run the installer (policy or Smart App Control)"
                                .to_string(),
                        ))
                    }
                    Err(LaunchFailure::Share) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Blocked(
                            "another program is holding the installer file open".to_string(),
                        ))
                    }
                    Err(LaunchFailure::Other(code)) => {
                        drop(staged_lock);
                        let _ = std::fs::remove_file(&staged_path);
                        Err(UpdateError::Failed(format!(
                            "installer failed to launch (ShellExecuteW code {code})"
                        )))
                    }
                }
            }
            ApplyMode::SelfSwap => {
                on_progress(UpdateProgress::Applying {
                    version: info.version.clone(),
                });
                let expected = parse_ver(&info.version)
                    .ok_or_else(|| UpdateError::Failed("invalid release version".to_string()))?;
                let exe = std::env::current_exe()
                    .map_err(|e| UpdateError::Failed(format!("cannot locate current exe: {e}")))?;
                let prev = apply::self_swap_exe(&exe, &bytes, expected)
                    .map_err(UpdateError::Failed)?;
                if let Err(e) = relaunch_updated(&exe, &["--updated", &info.version]) {
                    let _ = apply::put_back_exe(&exe, &prev);
                    return Err(UpdateError::Failed(e));
                }
                Ok(Some(info.version))
            }
        }
    }

    /// Downloads a release file. What comes back is from our releases, whole, and signed by us.
    fn download_checked(
        &self,
        info: &ReleaseInfo,
        user_agent: &str,
    ) -> Result<Vec<u8>, UpdateError> {
        let require_sig = !self.cfg.unsigned_allowed();
        let sig_url = match (require_sig, info.asset.sig_url.as_deref()) {
            (true, None) => {
                return Err(UpdateError::Unverified(format!(
                    "release v{} is missing its detached Ed25519 signature (.sig)",
                    info.version
                )));
            }
            (_, url) => url,
        };

        if !on_release_path(&self.cfg, &info.asset.url)
            || sig_url.is_some_and(|u| !on_release_path(&self.cfg, u))
        {
            return Err(UpdateError::Unverified(
                "release asset URL failed strict GitHub origin check".to_string(),
            ));
        }

        let bytes = http::https_get(
            &info.asset.url,
            user_agent,
            false,
            MAX_BINARY_BYTES,
            DOWNLOAD_TIMEOUT_SECS,
        )
        .map_err(UpdateError::Failed)?;

        let is_windows_exe = info.asset.name.to_ascii_lowercase().ends_with(".exe");
        if !verify_binary_bytes(&bytes, &info.asset, is_windows_exe) {
            return Err(UpdateError::Failed(
                "downloaded binary failed size, header, or SHA-256 verification".to_string(),
            ));
        }

        if let Some(sig_url) = sig_url {
            let sig_bytes =
                http::https_get(sig_url, user_agent, false, MAX_SIG_BYTES, SIG_TIMEOUT_SECS)
                    .map_err(|e| {
                        UpdateError::Unverified(format!("failed to download signature: {e}"))
                    })?;
            let sig_hex = std::str::from_utf8(&sig_bytes).map_err(|_| {
                UpdateError::Unverified("downloaded signature is not valid UTF-8".to_string())
            })?;
            verify_sig_payload(require_sig, self.cfg.signing_keys, &bytes, sig_hex)?;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_error_serialize_cleanly() {
        let status = UpdateStatus::Available {
            current: "1.0.0".to_string(),
            latest: "1.1.0".to_string(),
            asset_name: "App-Setup-1.1.0.exe".to_string(),
            size: 12345,
            signed: true,
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"status\":\"available\""));
        assert!(json.contains("\"latest\":\"1.1.0\""));

        let err = UpdateError::Unverified("bad sig".to_string());
        let err_json = serde_json::to_string(&err).unwrap();
        assert!(err_json.contains("\"kind\":\"unverified\""));
    }

    #[test]
    fn empty_signing_keys_fail_closed_even_with_128_hex_dummy_sig() {
        let dummy_sig = "aa".repeat(64);
        assert!(matches!(
            verify_sig_payload(true, &[], b"MZ-payload", &dummy_sig),
            Err(UpdateError::Unverified(_))
        ));
    }
}
