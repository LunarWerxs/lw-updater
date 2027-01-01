//! Windows `PendingFileRenameOperations` / `PendingFileRenameOperations2` check.
//!
//! Elevated Inno setups refuse to install over a file queued for rename/delete at reboot.
//! Checking up front lets the updater tell the user to restart Windows before downloading.

/// Parse every string from a `REG_MULTI_SZ` UTF-16 buffer, **preserving embedded empty strings**.
///
/// The rename list stores `(source, destination)` pairs where a queued delete uses an empty
/// destination string. Stopping at the first empty string would hide every entry after the
/// first delete in the list.
pub fn multi_sz_entries(wide: &[u16]) -> Vec<String> {
    let body = wide
        .strip_suffix(&[0, 0])
        .or_else(|| wide.strip_suffix(&[0]))
        .unwrap_or(wide);
    if body.is_empty() {
        return Vec::new();
    }
    body.split(|c| *c == 0)
        .map(String::from_utf16_lossy)
        .collect()
}

/// Strip Windows' prefix markers from a `PendingFileRenameOperations` entry:
/// optional `*<digits>`, optional `!`, and optional `\??\`.
pub fn strip_marks(entry: &str) -> &str {
    let mut s = entry;
    if let Some(rest) = s.strip_prefix('*') {
        s = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    s = s.strip_prefix('!').unwrap_or(s);
    s.strip_prefix(r"\??\").unwrap_or(s)
}

/// Returns `true` if `rest` (a lowercase path relative to the install folder) is a parked
/// top-level image (`<name>.dll.old<N>` or `<name>.exe.old<N>`).
///
/// Setup leaves parked images queued for deletion while Explorer or another host still maps
/// them; counting those would block every subsequent update until reboot.
pub fn is_parked_image(rest: &str) -> bool {
    if rest.contains('\\') || rest.contains('/') {
        return false;
    }
    let Some((name, n)) = rest.rsplit_once(".old") else {
        return false;
    };
    !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && (name.ends_with(".dll") || name.ends_with(".exe"))
}

/// Return entries from `list` that would block an elevated setup targeting `install_dir`.
pub fn blocking_names<'a>(list: &'a [String], install_dir: &str) -> Vec<&'a str> {
    let mut under = install_dir.trim_end_matches(['\\', '/']).to_lowercase();
    under.push('\\');
    list.iter()
        .map(|entry| strip_marks(entry))
        .filter(|path| {
            let lower = path.to_lowercase();
            lower
                .strip_prefix(&under)
                .is_some_and(|rest| !is_parked_image(rest))
        })
        .collect()
}

#[cfg(windows)]
fn reg_read_string(subkey: &str, value_name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows::core::PCWSTR;

    let key_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut size: u32 = 0;
    // SAFETY: NUL-terminated strings; null data pointer queries required byte size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if status.is_err() || size == 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: `buf` is large enough for `bytes` bytes of UTF-16 output.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if status.is_err() {
        return None;
    }
    let len = (bytes as usize) / 2;
    let slice = &buf[..len.min(buf.len())];
    let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
    let s = String::from_utf16_lossy(trimmed);
    (!s.trim().is_empty()).then_some(s)
}

#[cfg(windows)]
fn reg_read_multi_sz(subkey: &str, value_name: &str) -> Vec<String> {
    use windows::Win32::Foundation::ERROR_MORE_DATA;
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RegGetValueW};
    use windows::core::PCWSTR;

    let key_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut size: u32 = 0;
    // SAFETY: NUL-terminated strings; null data pointer queries required byte size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_MULTI_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if status.is_err() || size == 0 {
        return Vec::new();
    }
    for _ in 0..3 {
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` is allocated for `bytes` bytes of UTF-16 output.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key_w.as_ptr()),
                PCWSTR(val_w.as_ptr()),
                RRF_RT_REG_MULTI_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
        };
        if status == ERROR_MORE_DATA {
            size = bytes;
            continue;
        }
        if status.is_err() {
            return Vec::new();
        }
        let len = (bytes as usize) / 2;
        return multi_sz_entries(&buf[..len.min(buf.len())]);
    }
    Vec::new()
}

/// First entry in `PendingFileRenameOperations` / `PendingFileRenameOperations2` that blocks
/// an elevated setup for the `InstallLocation` stored under `uninstall_key` (HKLM).
#[cfg(windows)]
pub fn restart_blocker(uninstall_key: Option<&str>) -> Option<String> {
    let key = uninstall_key?;
    let install_dir = reg_read_string(key, "InstallLocation")?;
    let session = r"SYSTEM\CurrentControlSet\Control\Session Manager";
    let mut list = reg_read_multi_sz(session, "PendingFileRenameOperations");
    list.extend(reg_read_multi_sz(session, "PendingFileRenameOperations2"));
    blocking_names(&list, &install_dir)
        .first()
        .map(|s| (*s).to_string())
}

#[cfg(not(windows))]
pub fn restart_blocker(_uninstall_key: Option<&str>) -> Option<String> {
    None
}

/// Returns `true` when Windows has a pending rename/delete blocking `uninstall_key`.
pub fn restart_pending(uninstall_key: Option<&str>) -> bool {
    restart_blocker(uninstall_key).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_multi_sz(items: &[&str]) -> Vec<u16> {
        let mut out = Vec::new();
        for item in items {
            out.extend(item.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out
    }

    #[test]
    fn multi_sz_preserves_entries_after_embedded_empty_strings() {
        let raw = encode_multi_sz(&[
            r"\??\C:\Temp\chrome.old",
            "",
            r"\??\C:\Program Files\MyApp\app.exe",
            "",
        ]);
        let entries = multi_sz_entries(&raw);
        assert_eq!(
            entries,
            vec![
                r"\??\C:\Temp\chrome.old",
                "",
                r"\??\C:\Program Files\MyApp\app.exe",
                "",
            ]
        );
    }

    #[test]
    fn strips_windows_rename_marks() {
        assert_eq!(
            strip_marks(r"*1!\??\C:\Program Files\MyApp\foo.dll"),
            r"C:\Program Files\MyApp\foo.dll"
        );
        assert_eq!(
            strip_marks(r"*2\??\C:\Program Files\MyApp\foo.exe"),
            r"C:\Program Files\MyApp\foo.exe"
        );
        assert_eq!(
            strip_marks(r"!\??\C:\Program Files\MyApp\foo.exe"),
            r"C:\Program Files\MyApp\foo.exe"
        );
        assert_eq!(
            strip_marks(r"\??\C:\Program Files\MyApp\foo.exe"),
            r"C:\Program Files\MyApp\foo.exe"
        );
    }

    #[test]
    fn ignores_parked_old_images_and_flags_real_blockers() {
        let dir = r"C:\Program Files\MyApp";
        let list = vec![
            r"\??\C:\Temp\other.tmp".to_string(),
            String::new(),
            r"\??\C:\Program Files\MyApp\shell.dll.old1".to_string(),
            String::new(),
            r"\??\C:\Program Files\MyApp\app.exe.old23".to_string(),
            String::new(),
            r"\??\C:\Program Files\MyApp\sub\nested.dll.old1".to_string(),
            String::new(),
            r"*1!\??\C:\Program Files\MyApp\app.exe".to_string(),
            String::new(),
            r"\??\C:\Program Files\MyAppOther\app.exe".to_string(),
            String::new(),
        ];
        let blockers = blocking_names(&list, dir);
        assert_eq!(
            blockers,
            vec![
                r"C:\Program Files\MyApp\sub\nested.dll.old1",
                r"C:\Program Files\MyApp\app.exe",
            ]
        );
    }
}
