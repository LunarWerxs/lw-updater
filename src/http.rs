//! Minimal OS `curl` HTTPS-only downloader with strict caps and timeouts.

use std::io::Read;
use std::process::{Command, Stdio};

const MAX_STDERR_BYTES: usize = 8 * 1024;

/// Read up to `max_bytes` from `reader`, probing one extra byte to detect overflow
/// without buffering unbounded data into memory.
fn read_bounded(mut reader: impl Read, max_bytes: usize) -> std::io::Result<Result<Vec<u8>, ()>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let remaining = max_bytes - out.len();
        if remaining == 0 {
            let mut probe = [0u8; 1];
            loop {
                match reader.read(&mut probe) {
                    Ok(0) => return Ok(Ok(out)),
                    Ok(_) => return Ok(Err(())),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        let to_read = chunk.len().min(remaining);
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => return Ok(Ok(out)),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Fetch an `https://` URL using the OS `curl` binary (`curl.exe` on Windows).
///
/// Enforces:
/// - `--proto =https` and `--proto-redir =https` (no downgrade to HTTP/file/ftp)
/// - `--tlsv1.2`
/// - `--max-filesize` and strict bounded streaming stdout cap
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
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("failed to capture stdout from {program}"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("failed to capture stderr from {program}"))?;

    let (read_res, stderr_bytes) = std::thread::scope(|scope| {
        let stderr_task = scope.spawn(move || {
            let mut r = stderr;
            let mut kept = Vec::new();
            let mut discard = [0u8; 1024];
            loop {
                match r.read(&mut discard) {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                        if room > 0 {
                            kept.extend_from_slice(&discard[..n.min(room)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            kept
        });

        let read_res = read_bounded(stdout, max_bytes);
        if matches!(read_res, Ok(Err(()))) {
            let _ = child.kill();
        }
        let status = child.wait();
        let stderr_bytes = stderr_task.join().unwrap_or_default();
        ((read_res, status), stderr_bytes)
    });

    let (body_res, status_res) = read_res;
    let body = match body_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(())) => {
            return Err(format!(
                "response exceeded maximum allowed size ({max_bytes} bytes)"
            ));
        }
        Err(e) => return Err(format!("failed reading output from {program}: {e}")),
    };
    let status = status_res.map_err(|e| format!("failed waiting for {program}: {e}"))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let detail = stderr.trim();
        return if detail.is_empty() {
            Err(format!("{program} exited with {status}"))
        } else {
            Err(detail.to_string())
        };
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn refuses_non_https_urls() {
        assert!(https_get("http://example.com/a", "lw-updater-test", false, 1024, 5).is_err());
        assert!(https_get("file:///etc/passwd", "lw-updater-test", false, 1024, 5).is_err());
    }

    #[test]
    fn read_bounded_enforces_exact_cap() {
        assert_eq!(read_bounded(Cursor::new(b""), 0).unwrap(), Ok(vec![]));
        assert_eq!(read_bounded(Cursor::new(b"x"), 0).unwrap(), Err(()));
        assert_eq!(
            read_bounded(Cursor::new(b"hello"), 5).unwrap(),
            Ok(b"hello".to_vec())
        );
        assert_eq!(read_bounded(Cursor::new(b"hello!"), 5).unwrap(), Err(()));
        let large = vec![0xab; 40_000];
        assert_eq!(
            read_bounded(Cursor::new(&large), 40_000).unwrap(),
            Ok(large.clone())
        );
        assert_eq!(read_bounded(Cursor::new(&large), 39_999).unwrap(), Err(()));
    }
}
