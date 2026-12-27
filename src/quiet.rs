//! Installing without anybody asking: the new version takes the old one's place on disk while
//! copies may be running. They carry on as they are, and the next start is the new version.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::apply::{PREV_SUFFIXES, sibling_with_suffix};
use crate::release::{self, AssetKind, RepoConfig};
use crate::semver::{Version, is_newer, parse_ver};
use crate::verify::{self, pe_stamped_version};
use crate::{InstallLock, UpdateError, Updater};

/// How long a new program may take to answer `--version`.
const TRIAL: Duration = Duration::from_secs(20);

/// Another program of the same release, such as a command line tool beside the app. It is
/// replaced together with the app, and only where it is already installed.
#[derive(Debug, Clone, Copy)]
pub struct Companion {
    /// Its name in the release, as in `t1c-win-x64-1.2.3.exe` (see `asset_prefix`).
    pub asset_prefix: &'static str,
    /// Its file name beside the app.
    pub file: &'static str,
}

/// The version of the program file on disk, when it is newer than the copy that runs.
pub fn waiting_version(exe: &Path, running: &str) -> Option<String> {
    let on_disk = pe_stamped_version(exe)?;
    (on_disk > parse_ver(running)?).then(|| on_disk.to_string())
}

impl Updater {
    /// Downloads and checks the newest release and puts it in place of the program `exe` and its
    /// `companions`: all of them or none. Nothing is closed or started.
    ///
    /// The folder must be writable. Answers the version now on disk when it is new, or `None`
    /// when the newest one is there already. Every new file has to answer `--version` with the
    /// right number before the old one gives way, so a version that cannot start stays out.
    pub fn install_quietly(
        &self,
        exe: &Path,
        running: &str,
        companions: &[Companion],
    ) -> Result<Option<String>, UpdateError> {
        let cfg = self.config();
        if self.restart_pending() {
            return Err(UpdateError::RestartFirst);
        }
        let Some(_lock) = InstallLock::try_take(cfg.mutex_name) else {
            return Err(UpdateError::InProgress);
        };
        let installed = pe_stamped_version(exe).map_or(running.to_string(), |v| v.to_string());

        let json = release::fetch_latest_json(cfg, running).map_err(UpdateError::Failed)?;
        let main = find(cfg, &json, cfg.asset_prefix)?;
        if !is_newer(&main.version, &installed) {
            return Ok(None);
        }
        let mut wanted = vec![(exe.to_path_buf(), main.clone())];
        for c in companions {
            let file = exe.with_file_name(c.file);
            if file.is_file() {
                wanted.push((file, find(cfg, &json, c.asset_prefix)?));
            }
        }

        let user_agent = format!("{}/{running}", cfg.repo);
        let mut downloads = Vec::new();
        for (file, info) in wanted {
            downloads.push((file, self.download_checked(&info, &user_agent)?));
        }
        let version = parse_ver(&main.version)
            .ok_or_else(|| UpdateError::Failed("invalid release version".to_string()))?;
        put_in_place(&downloads, &|new| check_new(new, version, &installed))
            .map_err(UpdateError::Failed)?;
        if let (Some(key), Some(dir)) = (cfg.uninstall_key, exe.parent()) {
            set_installed_version(key, dir, &main.version);
        }
        Ok(Some(main.version))
    }
}

fn find(
    cfg: &RepoConfig,
    json: &serde_json::Value,
    prefix: &'static str,
) -> Result<release::ReleaseInfo, UpdateError> {
    let cfg = RepoConfig {
        asset_prefix: prefix,
        ..*cfg
    };
    release::release_from_json_for_kind(
        &cfg,
        json,
        std::env::consts::OS,
        release::native_arch(),
        AssetKind::Standalone,
    )
    .ok_or_else(|| UpdateError::Failed(format!("the release has no {prefix} for this platform")))
}

/// The number stamped into the file, where there is one, and the one it answers have to be right.
fn check_new(new: &Path, version: Version, installed: &str) -> Result<(), String> {
    if let Some(stamped) = pe_stamped_version(new) {
        verify::check_version_binding(Some(stamped), &version.to_string(), installed)
            .map_err(|e| e.to_string())?;
    }
    let said = asked_version(new)?;
    if said != Some(version) {
        return Err("the downloaded program is not the version it should be".to_string());
    }
    Ok(())
}

/// Runs `program --version` and reads the number at the end of what it says.
fn asked_version(program: &Path) -> Result<Option<Version>, String> {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let cannot = |e: std::io::Error| format!("the downloaded program does not start: {e}");
    let mut child = cmd
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(cannot)?;
    let end = Instant::now() + TRIAL;
    let status = loop {
        match child.try_wait().map_err(cannot)? {
            Some(status) => break status,
            None if Instant::now() >= end => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the downloaded program does not answer".to_string());
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    if !status.success() {
        return Err(format!("the downloaded program does not start: {status}"));
    }
    let mut said = String::new();
    if let Some(out) = child.stdout.take() {
        let _ = out.take(4096).read_to_string(&mut said);
    }
    Ok(said.split_whitespace().last().and_then(parse_ver))
}

/// Writes every new file beside the old one, checks them all, then swaps them all.
fn put_in_place(
    downloads: &[(PathBuf, Vec<u8>)],
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let staged = |file: &Path| sibling_with_suffix(file, ".new");
    let clean = || {
        for (file, _) in downloads {
            let _ = fs::remove_file(staged(file));
        }
    };
    for (file, bytes) in downloads {
        let new = staged(file);
        let ready = fs::write(&new, bytes)
            .map_err(|e| format!("the program's folder cannot be written to: {e}"))
            .and_then(|()| make_runnable(&new))
            .and_then(|()| check(&new));
        if let Err(e) = ready {
            clean();
            return Err(e);
        }
    }
    let mut done: Vec<(&Path, PathBuf)> = Vec::new();
    for (file, _) in downloads {
        // A copy that still runs keeps its file, so there can be some of these.
        let old = PREV_SUFFIXES
            .iter()
            .map(|s| sibling_with_suffix(file, s))
            .find(|p| {
                let _ = fs::remove_file(p);
                !p.exists()
            });
        let swapped = match &old {
            None => Err("too many older copies are still running".to_string()),
            Some(old) => fs::rename(file, old)
                .and_then(|()| {
                    fs::rename(staged(file), file).inspect_err(|_| {
                        let _ = fs::rename(old, file);
                    })
                })
                .map_err(|e| format!("the new version could not be put in place: {e}")),
        };
        match (swapped, old) {
            (Ok(()), Some(old)) => done.push((file, old)),
            (Err(e), _) => {
                for (file, old) in done {
                    let _ = fs::remove_file(file);
                    let _ = fs::rename(old, file);
                }
                clean();
                return Err(e);
            }
            (Ok(()), None) => {}
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_runnable(file: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(file, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn make_runnable(_: &Path) -> Result<(), String> {
    Ok(())
}

/// Writes the new number on the entry in "Installed apps", if setup installed this copy here.
#[cfg(windows)]
fn set_installed_version(key: &str, dir: &Path, version: &str) {
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegGetValueW, RegSetKeyValueW,
    };
    use windows::core::{HSTRING, w};
    let key = HSTRING::from(key);
    let mut buf = [0u16; 1024];
    let mut size = size_of_val(&buf) as u32;
    // SAFETY: the names are null-terminated, and `size` is the size of `buf` in bytes.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            w!("InstallLocation"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    let folder = |s: &str| s.trim_end_matches('\\').to_lowercase();
    let end = buf.iter().position(|c| *c == 0).unwrap_or(0);
    let there = String::from_utf16_lossy(&buf[..end]);
    if read.is_err() || folder(&there) != folder(&dir.to_string_lossy()) {
        return;
    }
    let data: Vec<u16> = version.encode_utf16().chain([0]).collect();
    // SAFETY: `data` is null-terminated, and its size in bytes includes that end.
    let _ = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            w!("DisplayVersion"),
            REG_SZ.0,
            Some(data.as_ptr().cast()),
            size_of_val(&data[..]) as u32,
        )
    };
}

#[cfg(not(windows))]
fn set_installed_version(_: &str, _: &Path, _: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lw-updater-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }

    #[test]
    fn the_app_and_its_companion_are_replaced_together() {
        let dir = folder("together");
        let (app, cli) = (dir.join("app.exe"), dir.join("cli.exe"));
        fs::write(&app, "old app").unwrap();
        fs::write(&cli, "old cli").unwrap();
        // Left by an update before this one, whose copy has ended since.
        fs::write(dir.join("app.exe.prev"), "older app").unwrap();
        let new = [
            (app.clone(), b"new app".to_vec()),
            (cli.clone(), b"new cli".to_vec()),
        ];
        put_in_place(&new, &|_| Ok(())).unwrap();
        assert_eq!(fs::read(&app).unwrap(), b"new app");
        assert_eq!(fs::read(&cli).unwrap(), b"new cli");
        assert_eq!(fs::read(dir.join("app.exe.prev")).unwrap(), b"old app");
        assert_eq!(
            names(&dir),
            ["app.exe", "app.exe.prev", "cli.exe", "cli.exe.prev"]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_bad_file_changes_nothing() {
        let dir = folder("one-bad");
        let (app, cli) = (dir.join("app.exe"), dir.join("cli.exe"));
        fs::write(&app, "old app").unwrap();
        fs::write(&cli, "old cli").unwrap();
        let new = [
            (app.clone(), b"new app".to_vec()),
            (cli.clone(), b"new cli".to_vec()),
        ];
        let refuse_cli = |p: &Path| {
            if p.to_string_lossy().contains("cli.exe") {
                return Err("no".to_string());
            }
            Ok(())
        };
        assert!(put_in_place(&new, &refuse_cli).is_err());
        assert_eq!(fs::read(&app).unwrap(), b"old app");
        assert_eq!(names(&dir), ["app.exe", "cli.exe"]);

        // The second one is gone by the time of the swap: the first goes back.
        fs::remove_file(&cli).unwrap();
        assert!(put_in_place(&new, &|_| Ok(())).is_err());
        assert_eq!(fs::read(&app).unwrap(), b"old app");
        assert_eq!(names(&dir), ["app.exe"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_is_no_program_is_refused() {
        let dir = folder("no-program");
        let file = dir.join("app.exe.new");
        fs::write(&file, "MZ but nothing more").unwrap();
        make_runnable(&file).unwrap();
        assert!(check_new(&file, Version(1, 2, 3), "1.0.0").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `rustc` starts and answers, but not with the wanted number.
    #[test]
    fn a_program_that_says_another_number_is_refused() {
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        assert!(asked_version(Path::new(&rustc)).is_ok());
        assert!(check_new(Path::new(&rustc), Version(1, 2, 3), "1.0.0").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_running_copy_carries_on() {
        let dir = folder("running");
        let app = dir.join("app.exe");
        let windows = std::env::var_os("SystemRoot").unwrap();
        fs::copy(Path::new(&windows).join(r"System32\PING.EXE"), &app).unwrap();
        let mut copy = Command::new(&app)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        for new in ["first", "second"] {
            let new = [(app.clone(), new.as_bytes().to_vec())];
            put_in_place(&new, &|_| Ok(())).unwrap();
        }
        assert_eq!(fs::read(&app).unwrap(), b"second");
        assert!(copy.try_wait().unwrap().is_none(), "the running copy ended");
        // Its own file is still there, and what replaced it in between is not needed any more.
        assert_eq!(names(&dir), ["app.exe", "app.exe.prev", "app.exe.prev2"]);
        copy.kill().unwrap();
        copy.wait().unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// With a real release: ThatOneFile 1.2.6 and its command line tool become the newest ones.
    #[cfg(windows)]
    #[test]
    fn a_real_release_installs_itself() {
        if std::env::var_os("LW_UPDATER_ONLINE_TESTS").is_none() {
            return;
        }
        const KEY: [u8; 32] = [
            0xfa, 0xf3, 0x0c, 0xe8, 0xd1, 0xd7, 0x67, 0x47, 0xf0, 0x37, 0x63, 0x71, 0xa6, 0xa8,
            0xcf, 0x02, 0x61, 0x18, 0x61, 0x54, 0xd2, 0x36, 0x23, 0x9e, 0x89, 0x1e, 0x07, 0xc6,
            0x1a, 0xdc, 0x14, 0xe7,
        ];
        let cfg = |signing_keys| RepoConfig {
            owner: "LunarWerxs",
            repo: "ThatOneFile",
            asset_prefix: "ThatOneFile",
            signing_keys,
            uninstall_key: None,
            mutex_name: "lw-updater-online-test",
            allow_unsigned_when_no_keys: false,
        };
        let cli = Companion {
            asset_prefix: "t1f",
            file: "t1f.exe",
        };
        let dir = folder("real");
        let (app, tool) = (dir.join("ThatOneFile.exe"), dir.join("t1f.exe"));
        let from = "https://github.com/LunarWerxs/ThatOneFile/releases/download/v1.2.6";
        for (file, name) in [(&app, "ThatOneFile"), (&tool, "t1f")] {
            let url = format!("{from}/{name}-win-x64-1.2.6.exe");
            let old = crate::http::https_get(&url, "lw-updater-test", false, 64 << 20, 60).unwrap();
            fs::write(file, old).unwrap();
        }
        let before = fs::read(&app).unwrap();

        // Signed by somebody else: nothing changes.
        let stranger = Updater::new(cfg(&[[7; 32]]));
        assert!(stranger.install_quietly(&app, "1.2.6", &[cli]).is_err());
        assert_eq!(fs::read(&app).unwrap(), before);
        assert_eq!(names(&dir), ["ThatOneFile.exe", "t1f.exe"]);

        let ours = Updater::new(cfg(&[KEY]));
        let new = ours
            .install_quietly(&app, "1.2.6", &[cli])
            .unwrap()
            .unwrap();
        assert_eq!(waiting_version(&app, "1.2.6"), Some(new.clone()));
        assert_eq!(waiting_version(&app, &new), None);
        assert_eq!(asked_version(&tool).unwrap(), parse_ver(&new));
        // The copy that still runs is the old one, and it does not download the same again.
        assert_eq!(ours.install_quietly(&app, "1.2.6", &[cli]).unwrap(), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
