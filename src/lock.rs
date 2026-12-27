//! Cross-process user-only install mutex (`Local\<mutex_name>`) preventing concurrent updates.

/// Held for the duration of a download/install so double-clicks or racing instances never
/// launch two concurrent downloads or installers.
#[cfg(windows)]
pub struct InstallLock(Option<windows::Win32::Foundation::HANDLE>);

#[cfg(not(windows))]
pub struct InstallLock;

#[cfg(windows)]
impl InstallLock {
    /// Attempt to acquire `Local\<mutex_name>` without blocking.
    ///
    /// Returns `None` if another process already holds the lock. Fails open (`Some(empty)`)
    /// if the mutex object cannot be created at all.
    pub fn try_take(mutex_name: &str) -> Option<Self> {
        use windows::Win32::Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
        use windows::core::PCWSTR;

        let name = if mutex_name.starts_with("Local\\") || mutex_name.starts_with("Global\\") {
            mutex_name.to_string()
        } else {
            format!("Local\\{mutex_name}")
        };
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated and outlives `CreateMutexW`.
        let Ok(handle) = (unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }) else {
            return Some(Self(None));
        };
        // SAFETY: `handle` is the valid mutex handle just returned by `CreateMutexW`.
        let wait = unsafe { WaitForSingleObject(handle, 0) };
        if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
            Some(Self(Some(handle)))
        } else {
            // SAFETY: closing the handle we opened and will not keep.
            unsafe {
                let _ = CloseHandle(handle);
            }
            None
        }
    }
}

#[cfg(not(windows))]
impl InstallLock {
    pub fn try_take(_mutex_name: &str) -> Option<Self> {
        Some(Self)
    }
}

#[cfg(not(windows))]
impl Drop for InstallLock {
    fn drop(&mut self) {}
}

#[cfg(windows)]
impl Drop for InstallLock {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::ReleaseMutex;
        if let Some(handle) = self.0.take() {
            // SAFETY: this lock owns `handle` and releases/closes it once.
            unsafe {
                let _ = ReleaseMutex(handle);
                let _ = CloseHandle(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_lock_acquires_and_releases() {
        let name = format!("lw-updater-test-{}", std::process::id());
        let first = InstallLock::try_take(&name);
        assert!(first.is_some());
        drop(first);
        let second = InstallLock::try_take(&name);
        assert!(second.is_some());
    }
}
