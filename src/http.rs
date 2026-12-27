//! Minimal OS `curl` HTTPS-only downloader with strict caps and timeouts.

use std::process::Command;

/// Fetch an `https://` URL using the OS `curl` binary (`curl.exe` on Windows).
///
/// Enforces:
/// - `--proto =https` and `--proto-redir =https` (no downgrade to HTTP/file/ftp)
/// - `--tlsv1.2`
/// - `--max-filesize` and in-memory length cap
/// - bounded `--connect-timeout` and `--max-time`
/// - `CREATE_NO_WINDOW` on Windows so no console flashes
pub fn https_get(
    url: &str,
    user_agent: &str,
    accept_github_json: bool,
    max_bytes: usize,
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err("refusing non-HTTPS URL".to_string());
    }
    let program = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "15",
        "--max-time",
        &timeout_secs.to_string(),
        "--max-filesize",
        &max_bytes.to_string(),
        "-A",
        user_agent,
    ]);
    if accept_github_json {
        cmd.args(["-H", "Accept: application/vnd.github+json"]);
    }
    cmd.arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        return if detail.is_empty() {
            Err(format!("{program} exited with {}", out.status))
        } else {
            Err(detail.to_string())
        };
    }
    if out.stdout.len() > max_bytes {
        return Err(format!(
            "response exceeded maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_https_urls() {
        assert!(https_get("http://example.com/a", "lw-updater-test", false, 1024, 5).is_err());
        assert!(https_get("file:///etc/passwd", "lw-updater-test", false, 1024, 5).is_err());
    }
}
