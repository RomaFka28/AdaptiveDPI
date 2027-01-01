//! Named-mutex single-instance guard for Windows GUI processes.

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;

/// RAII guard holding a Windows named mutex for the lifetime of a process.
///
/// The mutex handle is released automatically on [`Drop`].
pub struct SingleInstanceGuard {
    handle: HANDLE,
}

impl SingleInstanceGuard {
    /// Tries to acquire a named mutex without blocking.
    ///
    /// Returns:
    /// - `Ok(Some(guard))` when this process is the first owner;
    /// - `Ok(None)` when another instance already owns the mutex;
    /// - `Err(message)` when the name is invalid or `CreateMutexW` fails.
    pub fn try_acquire(name: &str) -> Result<Option<Self>, String> {
        if name.is_empty() || name.contains('\0') {
            return Err("single-instance mutex name must be non-empty without NUL".to_owned());
        }
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer for the duration
        // of the call; `lpMutexAttributes` is null for default security and
        // `bInitialOwner` is FALSE because mutex existence alone marks ownership.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        // SAFETY: `GetLastError` reads the calling thread's error slot right after
        // `CreateMutexW` before any other Win32 call can overwrite it.
        let last_error = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(format!("CreateMutexW failed with Win32 error {last_error}"));
        }
        if last_error == ERROR_ALREADY_EXISTS {
            // SAFETY: `handle` is a valid mutex handle returned by `CreateMutexW`
            // that this guard will not retain.
            unsafe {
                CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(Self { handle }))
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is owned exclusively by this guard and was
            // obtained from `CreateMutexW`.
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_name(tag: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(
            r"Local\AdaptiveDPI.Test.SingleInstance.{}.{}.{}",
            tag,
            std::process::id(),
            id
        )
    }

    #[test]
    fn acquires_rejects_duplicate_and_releases_on_drop() {
        let name = unique_name("raii");
        let first = SingleInstanceGuard::try_acquire(&name)
            .expect("first acquire must succeed")
            .expect("first acquire must own mutex");
        let second = SingleInstanceGuard::try_acquire(&name)
            .expect("second acquire must not return error");
        assert!(second.is_none(), "second acquire must report already held");

        drop(first);

        let third = SingleInstanceGuard::try_acquire(&name)
            .expect("third acquire after drop must succeed")
            .expect("third acquire after drop must re-acquire mutex");
        drop(third);
    }

    #[test]
    fn rejects_invalid_names() {
        assert!(SingleInstanceGuard::try_acquire("").is_err());
        assert!(SingleInstanceGuard::try_acquire("Local\\bad\0name").is_err());
    }
}
