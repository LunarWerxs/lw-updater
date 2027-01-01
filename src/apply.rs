//! Applying a verified update: elevated silent setup (`ShellExecuteW("runas")`) or
//! standalone/portable executable self-swap (`.prev` rename-aside + relaunch).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::semver::Version;

/// Default silent flags for elevated Inno Setup / NSIS installers.
pub const DEFAULT_ELEVATED_FLAGS: &str = "/SILENT /NORESTART";

/// How to apply a downloaded and verified update binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// Launch a verified setup executable elevated via `ShellExecuteW("runas")`.
    /// On success, the caller should exit promptly while keeping the staged file's read-only
    /// lock and the cross-process install mutex held until setup terminates this process.
    ElevatedSetup {
        /// Installer flags (e.g. `"/SILENT /NORESTART"` or `"/SILENT /NORESTART /UPDATED"`).
        flags: &'static str,
    },
    /// Replace the running executable in place (rename current -> `.prev`, write verified
    /// binary, relaunch cleanly). Used for portable and user-directory installs.
    SelfSwap,
}

/// Probe whether `dir` is writable by the current user by creating and removing a temp file.
pub fn can_write_install_dir(dir: &Path) -> bool {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".lw-updater-write-probe-{}-{nonce}",
        std::process::id()
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Pick [`ApplyMode::SelfSwap`] when the executable's directory is writable, or
/// [`ApplyMode::ElevatedSetup`] otherwise (e.g. `Program Files`).
pub fn recommended_mode(exe_path: &Path, elevated_flags: &'static str) -> ApplyMode {
    if exe_path.parent().is_some_and(can_write_install_dir) {
        ApplyMode::SelfSwap
    } else {
        ApplyMode::ElevatedSetup {
            flags: elevated_flags,
        }
    }
}

/// Structured classification of a failed `ShellExecuteW("runas")` launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchFailure {
    /// User declined the UAC prompt.
    Cancelled,
    /// Standard account cannot satisfy the elevation prompt.
    NeedsAdmin,
    /// Staged setup vanished or antivirus reported infection/deletion.
    AvRemoved,
    /// Access denied (antivirus, Smart App Control, or policy).
    Refused,
    /// Another process holds the setup file open (`SE_ERR_SHARE`).
    Share,
    /// Unclassified `ShellExecuteW` return code.
    Other(u32),
}

/// Pure classifier mapping `(se_code, last_error, installer_gone, standard_user)` to a
/// [`LaunchFailure`].
pub fn classify_launch_failure(
    se_code: u32,
    last_error: u32,
    installer_gone: bool,
    standard_user: bool,
) -> LaunchFailure {
    const SE_ERR_FNF: u32 = 2;
    const SE_ERR_PNF: u32 = 3;
    const SE_ERR_ACCESSDENIED: u32 = 5;
    const SE_ERR_SHARE: u32 = 26;
    const ERROR_VIRUS_INFECTED: u32 = 225;
    const ERROR_VIRUS_DELETED: u32 = 226;
    const ERROR_CANCELLED: u32 = 1223;

    if installer_gone
        || matches!(se_code, SE_ERR_FNF | SE_ERR_PNF)
        || matches!(last_error, ERROR_VIRUS_INFECTED | ERROR_VIRUS_DELETED)
    {
        return LaunchFailure::AvRemoved;
    }
    if last_error == ERROR_CANCELLED {
        return if standard_user {
            LaunchFailure::NeedsAdmin
        } else {
            LaunchFailure::Cancelled
        };
    }
    if se_code == SE_ERR_ACCESSDENIED {
        return LaunchFailure::Refused;
    }
    if se_code == SE_ERR_SHARE {
        return LaunchFailure::Share;
    }
    LaunchFailure::Other(se_code)
}

#[cfg(windows)]
fn is_standard_user() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_QUERY, TokenElevation,
        TokenElevationType, TokenElevationTypeDefault,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: valid process token handle closed before return; exact-sized out buffers.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        // Short-circuit: already-elevated / UAC-disabled admin accounts also report
        // `TokenElevationTypeDefault`, so check `TokenElevation` first.
        let mut elev = TOKEN_ELEVATION::default();
        let mut elev_len = 0u32;
        let elev_ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(core::ptr::addr_of_mut!(elev).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut elev_len,
        )
        .is_ok();
        if elev_ok && elev.TokenIsElevated != 0 {
            let _ = CloseHandle(token);
            return false;
        }
        let mut kind = TOKEN_ELEVATION_TYPE::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevationType,
            Some(core::ptr::addr_of_mut!(kind).cast()),
            size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && kind == TokenElevationTypeDefault
    }
}

/// Launch a verified installer silently and elevated via `ShellExecuteW("runas")`.
#[cfg(windows)]
pub fn launch_elevated_setup(path: &Path, flags: &str) -> Result<(), LaunchFailure> {
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let effective_flags = if flags.trim().is_empty() {
        DEFAULT_ELEVATED_FLAGS
    } else {
        flags
    };
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = path
        .display()
        .to_string()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params: Vec<u16> = effective_flags
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: all wide strings are NUL-terminated and live across `ShellExecuteW`.
    let (ret, last_error) = unsafe {
        let ret = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        (ret.0 as usize, GetLastError().0)
    };
    if ret > 32 {
        Ok(())
    } else {
        Err(classify_launch_failure(
            ret as u32,
            last_error,
            !path.exists(),
            is_standard_user(),
        ))
    }
}

#[cfg(not(windows))]
pub fn launch_elevated_setup(_path: &Path, _flags: &str) -> Result<(), LaunchFailure> {
    Err(LaunchFailure::Refused)
}

pub(crate) fn sibling_with_suffix(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) const PREV_SUFFIXES: [&str; 4] = [".prev", ".prev2", ".prev3", ".prev4"];

/// Best-effort cleanup of leftover `.prev*` and `.new` files beside `exe`.
pub fn tidy_swap_leftovers(exe: &Path) {
    for suffix in PREV_SUFFIXES.iter().chain(&[".new"]) {
        let _ = fs::remove_file(sibling_with_suffix(exe, suffix));
    }
}

/// Replace `exe` atomically by renaming the current binary to `.prev` (or `.prev2`..`.prev4`
/// if an older image is still mapped), verifying the new binary's PE stamp on Windows, and
/// moving `.new` into place. Rolls back if moving `.new` into place fails.
///
/// Returns the backup `.prev*` path on success.
pub fn self_swap_exe(
    exe: &Path,
    verified_bytes: &[u8],
    expected_version: Version,
) -> Result<PathBuf, String> {
    tidy_swap_leftovers(exe);
    let staged = sibling_with_suffix(exe, ".new");
    fs::write(&staged, verified_bytes)
        .map_err(|e| format!("failed to write staged binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to mark staged binary executable: {e}"))?;
    }

    #[cfg(windows)]
    {
        if crate::verify::pe_stamped_version(&staged) != Some(expected_version) {
            let _ = fs::remove_file(&staged);
            return Err("staged binary version stamp does not match expected version".to_string());
        }
    }
    #[cfg(not(windows))]
    let _ = expected_version;

    let Some(prev) = PREV_SUFFIXES
        .iter()
        .map(|s| sibling_with_suffix(exe, s))
        .find(|p| !p.exists())
    else {
        let _ = fs::remove_file(&staged);
        return Err("could not reserve a backup .prev filename beside executable".to_string());
    };

    if let Err(e) = fs::rename(exe, &prev) {
        let _ = fs::remove_file(&staged);
        return Err(format!("failed to move current binary aside: {e}"));
    }
    if let Err(e) = fs::rename(&staged, exe) {
        let _ = fs::rename(&prev, exe);
        let _ = fs::remove_file(&staged);
        return Err(format!("failed to install verified binary: {e}"));
    }
    Ok(prev)
}

/// Roll back a [`self_swap_exe`] by restoring `prev` over `exe`.
pub fn put_back_exe(exe: &Path, prev: &Path) -> Result<(), String> {
    let bad = sibling_with_suffix(exe, ".new");
    let _ = fs::remove_file(&bad);
    fs::rename(exe, &bad).map_err(|e| format!("failed to move bad binary aside: {e}"))?;
    if let Err(e) = fs::rename(prev, exe) {
        let _ = fs::rename(&bad, exe);
        return Err(format!("failed to restore previous binary: {e}"));
    }
    let _ = fs::remove_file(&bad);
    Ok(())
}

/// Spawn `exe` cleanly with `args` so the updated copy takes over.
pub fn relaunch_updated(exe: &Path, args: &[&str]) -> Result<(), String> {
    Command::new(exe)
        .args(args)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to relaunch updated binary: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_launch_failures_accurately() {
        assert_eq!(
            classify_launch_failure(5, 1223, false, false),
            LaunchFailure::Cancelled
        );
        assert_eq!(
            classify_launch_failure(5, 1223, false, true),
            LaunchFailure::NeedsAdmin
        );
        assert_eq!(
            classify_launch_failure(5, 0, true, false),
            LaunchFailure::AvRemoved
        );
        assert_eq!(
            classify_launch_failure(2, 0, false, false),
            LaunchFailure::AvRemoved
        );
        assert_eq!(
            classify_launch_failure(5, 225, false, false),
            LaunchFailure::AvRemoved
        );
        assert_eq!(
            classify_launch_failure(5, 0, false, false),
            LaunchFailure::Refused
        );
        assert_eq!(
            classify_launch_failure(26, 0, false, false),
            LaunchFailure::Share
        );
        assert_eq!(
            classify_launch_failure(31, 0, false, false),
            LaunchFailure::Other(31)
        );
    }

    #[test]
    fn can_write_install_dir_detects_writable_temp_dir() {
        let dir = std::env::temp_dir().join(format!("lw-updater-writable-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(can_write_install_dir(&dir));
        assert_eq!(
            recommended_mode(&dir.join("app.exe"), DEFAULT_ELEVATED_FLAGS),
            ApplyMode::SelfSwap
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn put_back_restores_previous_binary() {
        let dir = std::env::temp_dir().join(format!("lw-updater-swap-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        let prev = sibling_with_suffix(&exe, ".prev");
        fs::write(&exe, b"new-bad").unwrap();
        fs::write(&prev, b"old-good").unwrap();
        put_back_exe(&exe, &prev).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"old-good");
        assert!(!prev.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
