//! Cryptographic verification (SHA-256 + Ed25519 key ring), PE `VS_VERSIONINFO`
//! anti-downgrade version binding, and locked read-only staging.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::release::ReleaseAsset;
use crate::semver::{Version, parse_ver};

/// Compute lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in &digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a 128-character hex string (case-insensitive, surrounding whitespace trimmed) into a
/// raw 64-byte Ed25519 signature.
pub fn parse_sig_hex(sig_hex: &str) -> Option<[u8; 64]> {
    let s = sig_hex.trim().as_bytes();
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_nibble(s[i * 2])?;
        let lo = hex_nibble(s[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Some(out)
}

/// Verify a detached Ed25519 signature (128-char hex) against a single 32-byte public key.
pub fn verify_signature(key: &[u8; 32], bytes: &[u8], sig_hex: &str) -> bool {
    let Some(sig_bytes) = parse_sig_hex(sig_hex) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    verifying_key
        .verify(bytes, &Signature::from_bytes(&sig_bytes))
        .is_ok()
}

/// Verify a detached Ed25519 signature against a key ring.
///
/// Returns `true` if ANY key in `keys` verifies the signature. An empty ring verifies nothing.
pub fn verify_signature_any(keys: &[[u8; 32]], bytes: &[u8], sig_hex: &str) -> bool {
    keys.iter().any(|key| verify_signature(key, bytes, sig_hex))
}

/// Read the `VS_VERSIONINFO` file version stamped inside a Windows PE executable.
#[cfg(windows)]
pub fn pe_stamped_version(path: &Path) -> Option<Version> {
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    use windows::core::{HSTRING, w};

    let wide = HSTRING::from(path.as_os_str());
    // SAFETY: valid NUL-terminated path string, buffer sized by `GetFileVersionInfoSizeW`,
    // and `info` points into `buf` for the duration of this block.
    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(&wide, Some(&mut handle));
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        GetFileVersionInfoW(&wide, Some(0), size, buf.as_mut_ptr().cast()).ok()?;
        let mut info: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if !VerQueryValueW(buf.as_ptr().cast(), w!("\\"), &mut info, &mut len).as_bool()
            || info.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let fixed = std::ptr::read_unaligned(info as *const VS_FIXEDFILEINFO);
        if fixed.dwSignature != 0xFEEF_04BD {
            return None;
        }
        Some(Version(
            fixed.dwFileVersionMS >> 16,
            fixed.dwFileVersionMS & 0xFFFF,
            fixed.dwFileVersionLS >> 16,
        ))
    }
}

#[cfg(not(windows))]
pub fn pe_stamped_version(_path: &Path) -> Option<Version> {
    None
}

/// Reason why PE version binding refused a downloaded executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionRefusal {
    NoStamp,
    BadAdvertisedTag(String),
    BadCurrentVersion(String),
    Mismatch {
        stamped: Version,
        advertised: Version,
    },
    NotNewer {
        stamped: Version,
        current: Version,
    },
}

impl std::fmt::Display for VersionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStamp => write!(f, "downloaded binary has no readable version stamp"),
            Self::BadAdvertisedTag(t) => write!(f, "invalid advertised release tag '{t}'"),
            Self::BadCurrentVersion(c) => write!(f, "invalid current version '{c}'"),
            Self::Mismatch {
                stamped,
                advertised,
            } => write!(
                f,
                "binary version {stamped} does not match advertised release {advertised}"
            ),
            Self::NotNewer { stamped, current } => {
                write!(
                    f,
                    "binary version {stamped} is not newer than current {current}"
                )
            }
        }
    }
}

/// Anti-downgrade binding: `stamped == advertised && stamped > current`.
pub fn check_version_binding(
    stamped: Option<Version>,
    advertised_tag: &str,
    current_ver: &str,
) -> Result<(), VersionRefusal> {
    let stamped = stamped.ok_or(VersionRefusal::NoStamp)?;
    let advertised = parse_ver(advertised_tag)
        .ok_or_else(|| VersionRefusal::BadAdvertisedTag(advertised_tag.to_string()))?;
    let current = parse_ver(current_ver)
        .ok_or_else(|| VersionRefusal::BadCurrentVersion(current_ver.to_string()))?;
    if stamped != advertised {
        return Err(VersionRefusal::Mismatch {
            stamped,
            advertised,
        });
    }
    if stamped <= current {
        return Err(VersionRefusal::NotNewer { stamped, current });
    }
    Ok(())
}

/// Validate downloaded bytes against the asset's size, mandatory SHA-256 digest, and optional
/// PE `MZ` header check (for Windows `.exe` payloads).
pub fn verify_binary_bytes(bytes: &[u8], asset: &ReleaseAsset, require_pe_magic: bool) -> bool {
    if require_pe_magic && !bytes.starts_with(b"MZ") {
        return false;
    }
    if asset.size != 0 && bytes.len() as u64 != asset.size {
        return false;
    }
    sha256_hex(bytes) == asset.sha256
}

/// Error returned by [`write_locked_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageError {
    Write(&'static str),
    Reverify,
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write(detail) => write!(f, "{detail}"),
            Self::Reverify => write!(
                f,
                "staged file failed re-verification through locked handle"
            ),
        }
    }
}

/// Stage verified bytes to `%TEMP%` with a read-only sharing lock held across launch.
///
/// 1. Creates the file with `create_new(true)` and `share_mode(0)` (exclusive access).
/// 2. Writes and `sync_all()`s the bytes, then **drops the write handle**.
/// 3. Re-opens **read-only** with `FILE_SHARE_READ` (denies writers and deleters, while
///    allowing Windows to map and execute the image without `SE_ERR_SHARE`).
/// 4. Reads back and re-verifies the bytes **through the held read-only handle**.
pub fn write_locked_file(
    prefix: &str,
    tag: &str,
    bytes: &[u8],
    asset: &ReleaseAsset,
    require_pe_magic: bool,
) -> Result<(PathBuf, File), StageError> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir();

    for attempt in 0..16u8 {
        let path = temp_dir.join(format!(
            "{prefix}-{tag}-{}-{nonce}-{attempt}.exe",
            std::process::id()
        ));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(StageError::Write("could not create temporary staging file")),
        };

        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if written.is_err() {
            let _ = fs::remove_file(&path);
            return Err(StageError::Write("could not write temporary staging file"));
        }

        let mut ro_opts = OpenOptions::new();
        ro_opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
            ro_opts.share_mode(FILE_SHARE_READ.0);
        }
        let Ok(mut ro_file) = ro_opts.open(&path) else {
            let _ = fs::remove_file(&path);
            return Err(StageError::Write(
                "could not re-open temporary staging file read-only",
            ));
        };

        let mut on_disk = Vec::with_capacity(bytes.len());
        if ro_file.read_to_end(&mut on_disk).is_err()
            || !verify_binary_bytes(&on_disk, asset, require_pe_magic)
        {
            drop(ro_file);
            let _ = fs::remove_file(&path);
            return Err(StageError::Reverify);
        }

        return Ok((path, ro_file));
    }

    Err(StageError::Write(
        "could not reserve a unique temporary staging path",
    ))
}

/// Remove stale updater-staged files in `%TEMP%` older than one hour.
pub fn sweep_stale_files(prefix: &str) {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let Some(cutoff) = SystemTime::now().checked_sub(Duration::from_secs(3600)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if is_staged_name(prefix, &name)
            && entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t < cutoff)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn is_staged_name(prefix: &str, name: &str) -> bool {
    let expected_prefix = format!("{prefix}-");
    name.strip_prefix(&expected_prefix)
        .and_then(|rest| rest.strip_suffix(".exe"))
        .is_some_and(|mid| mid.matches('-').count() >= 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    #[test]
    fn two_key_ring_verifies_and_rejects_tampering() {
        let primary = SigningKey::from_bytes(&[11u8; 32]);
        let backup = SigningKey::from_bytes(&[22u8; 32]);
        let stranger = SigningKey::from_bytes(&[33u8; 32]);
        let ring = [
            primary.verifying_key().to_bytes(),
            backup.verifying_key().to_bytes(),
        ];

        let payload = b"MZ-verified-release-bytes";
        let sig_primary = to_hex(&primary.sign(payload).to_bytes());
        let sig_backup = to_hex(&backup.sign(payload).to_bytes());
        let sig_stranger = to_hex(&stranger.sign(payload).to_bytes());

        assert!(verify_signature_any(&ring, payload, &sig_primary));
        assert!(verify_signature_any(
            &ring,
            payload,
            &format!("  {}\n", sig_backup.to_ascii_uppercase())
        ));
        assert!(!verify_signature_any(&ring, payload, &sig_stranger));
        assert!(!verify_signature_any(
            &ring,
            b"MZ-tampered-bytes",
            &sig_primary
        ));
        assert!(!verify_signature_any(&ring, payload, "deadbeef"));
        assert!(!verify_signature_any(&[], payload, &sig_primary));
    }

    #[test]
    fn pe_version_binding_enforces_exact_match_and_upgrade() {
        assert_eq!(
            check_version_binding(Some(Version(2, 0, 0)), "v2.0.0", "1.9.9"),
            Ok(())
        );
        assert_eq!(
            check_version_binding(None, "2.0.0", "1.0.0"),
            Err(VersionRefusal::NoStamp)
        );
        assert_eq!(
            check_version_binding(Some(Version(1, 5, 0)), "2.0.0", "1.0.0"),
            Err(VersionRefusal::Mismatch {
                stamped: Version(1, 5, 0),
                advertised: Version(2, 0, 0),
            })
        );
        assert_eq!(
            check_version_binding(Some(Version(1, 0, 0)), "1.0.0", "1.0.0"),
            Err(VersionRefusal::NotNewer {
                stamped: Version(1, 0, 0),
                current: Version(1, 0, 0),
            })
        );
        assert_eq!(
            check_version_binding(Some(Version(0, 9, 0)), "0.9.0", "1.0.0"),
            Err(VersionRefusal::NotNewer {
                stamped: Version(0, 9, 0),
                current: Version(1, 0, 0),
            })
        );
    }

    #[test]
    fn locked_staging_re_verifies_and_allows_readers_while_blocking_writers() {
        let bytes = b"MZ-sample-installer-payload".to_vec();
        let asset = ReleaseAsset {
            name: "Sample-Setup-2.0.0.exe".to_string(),
            url: String::new(),
            size: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            sig_url: None,
        };
        let (path, lock) =
            write_locked_file("lw-updater-stage-test", "2.0.0", &bytes, &asset, true).unwrap();

        // Concurrent reader succeeds.
        assert_eq!(fs::read(&path).unwrap(), bytes);

        // On Windows, a concurrent writer is blocked while the read-only lock is held.
        #[cfg(windows)]
        {
            assert!(OpenOptions::new().write(true).open(&path).is_err());
        }

        drop(lock);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn staged_name_filter_protects_user_downloads() {
        assert!(is_staged_name(
            "TestApp-stage",
            "TestApp-stage-1.2.3-456-999999-0.exe"
        ));
        assert!(!is_staged_name("TestApp-stage", "TestApp-Setup-1.2.3.exe"));
        assert!(!is_staged_name("TestApp-stage", "other-1-2-3.exe"));
    }
}
