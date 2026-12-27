//! Updates for a program that ordinary users may not replace, such as one in `Program Files`:
//! Windows itself starts the program once a day with the rights to do it, unseen.

use std::path::Path;

/// Whether only administrators can change what is in this folder. Windows runs the daily look
/// with every right there is, so a program that anybody could swap must never be started by it.
#[cfg(windows)]
pub fn is_protected(exe: &Path) -> bool {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };
    let Ok(exe) = std::fs::canonicalize(exe) else {
        return false;
    };
    [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
        .iter()
        .any(|id| {
            // SAFETY: Windows allocates the name, which is read once and then freed.
            let folder = unsafe {
                let Ok(name) = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) else {
                    return false;
                };
                let folder = name.to_string();
                CoTaskMemFree(Some(name.0.cast()));
                folder
            };
            folder
                .ok()
                .and_then(|f| std::fs::canonicalize(f).ok())
                .is_some_and(|f| exe.starts_with(f))
        })
}

#[cfg(any(windows, test))]
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The task as Windows wants it. A PC that was off at the time looks soon after it is on again,
/// and not every PC looks at the same minute.
#[cfg(any(windows, test))]
fn task_xml(exe: &str, args: &str, about: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{}</Description></RegistrationInfo>
  <Triggers><CalendarTrigger>
    <StartBoundary>2026-01-01T12:00:00</StartBoundary><Enabled>true</Enabled>
    <RandomDelay>PT4H</RandomDelay>
    <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
  </CalendarTrigger></Triggers>
  <Principals><Principal id="Author">
    <UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>
  </Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>{}</Command><Arguments>{}</Arguments>
  </Exec></Actions>
</Task>
"#,
        escaped(about),
        escaped(exe),
        escaped(args),
    )
}

#[cfg(windows)]
fn schtasks(args: &[&std::ffi::OsStr]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("schtasks.exe")
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| format!("could not reach Windows' task list: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
}

/// Has Windows run `exe args` once a day as the system. Needs administrator rights, and a program
/// that only administrators can change.
#[cfg(windows)]
pub fn start(name: &str, exe: &Path, args: &str) -> Result<(), String> {
    if !is_protected(exe) {
        return Err("only for a program in Program Files".to_string());
    }
    let about = format!(
        "Keeps {} up to date.",
        exe.file_stem().unwrap_or_default().display()
    );
    let xml = task_xml(&exe.to_string_lossy(), args, &about);
    let bytes: Vec<u8> = std::iter::once(0xFEFF)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    // Beside the program, where nobody else can change it in between.
    let file = crate::apply::sibling_with_suffix(exe, ".task.new");
    std::fs::write(&file, bytes).map_err(|e| format!("administrator rights are needed: {e}"))?;
    let done = schtasks(&[
        "/Create".as_ref(),
        "/F".as_ref(),
        "/TN".as_ref(),
        name.as_ref(),
        "/XML".as_ref(),
        file.as_os_str(),
    ]);
    let _ = std::fs::remove_file(&file);
    done
}

/// Takes the task away again. There being none is fine.
#[cfg(windows)]
pub fn stop(name: &str) -> Result<(), String> {
    let name = name.as_ref();
    if schtasks(&["/Query".as_ref(), "/TN".as_ref(), name]).is_err() {
        return Ok(());
    }
    schtasks(&["/Delete".as_ref(), "/F".as_ref(), "/TN".as_ref(), name])
}

#[cfg(not(windows))]
pub fn is_protected(_: &Path) -> bool {
    false
}

#[cfg(not(windows))]
pub fn start(_: &str, _: &Path, _: &str) -> Result<(), String> {
    Err("only on Windows".to_string())
}

#[cfg(not(windows))]
pub fn stop(_: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_break_out_of_the_task() {
        let xml = task_xml(
            r"C:\A & B\<x>.exe",
            "--update-now",
            "Keeps \"x\" up to date.",
        );
        assert!(xml.contains(r"<Command>C:\A &amp; B\&lt;x&gt;.exe</Command>"));
        assert!(xml.contains("Keeps &quot;x&quot; up to date."));
    }

    #[test]
    fn a_program_that_anybody_can_change_is_never_run_as_the_system() {
        let me = std::env::current_exe().unwrap();
        assert!(!is_protected(&me));
        assert!(start("lw-updater-test", &me, "--update-now").is_err());
    }

    /// Only where tests may change the PC: a rented one, as administrator.
    #[cfg(windows)]
    #[test]
    fn windows_takes_the_task_and_gives_it_back() {
        if std::env::var_os("LW_UPDATER_ADMIN_TESTS").is_none() {
            return;
        }
        let dir = Path::new(&std::env::var_os("ProgramFiles").unwrap()).join("lw-updater-test");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app & more.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        assert!(is_protected(&exe));
        let name = "lw-updater test";
        start(name, &exe, "--update-now").unwrap();
        start(name, &exe, "--update-now").unwrap();
        assert!(schtasks(&["/Query".as_ref(), "/TN".as_ref(), name.as_ref()]).is_ok());
        stop(name).unwrap();
        assert!(schtasks(&["/Query".as_ref(), "/TN".as_ref(), name.as_ref()]).is_err());
        stop(name).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
