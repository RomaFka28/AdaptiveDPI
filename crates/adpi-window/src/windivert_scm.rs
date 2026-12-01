//! Read-only WinDivert service state through the local SCM.
//!
//! No service is created, started, stopped or deleted here. A missing service
//! is the observable `Absent` state; any other API failure is an error so the
//! window never journals a guessed baseline. State, start type and image path
//! are read with `QueryServiceStatusEx` plus `QueryServiceConfigW` on the
//! same already-open service handle.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceConfigW, QueryServiceStatusEx, StartServiceW, QUERY_SERVICE_CONFIGW,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP,
    SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

use crate::state::{
    RestoreAction, RestoreOutcome, ServiceObservation, ServiceStartType, StateReader,
    StateRestorer, WindivertState,
};
use crate::text::sanitize;

pub use crate::state::WINDIVERT_SERVICE_NAME;

/// Maximum wide characters read from an SCM image path.
const MAX_IMAGE_PATH_WIDE: usize = 32 * 1024;

/// Standard delete access right handed to `OpenServiceW` (the `DELETE`
/// value from the Windows SDK; `windows-sys` 0.61 exposes it only under
/// `Win32_Storage_FileSystem`, which this crate does not enable, so the
/// value is named here instead of adding a feature).
const DELETE_ACCESS: u32 = 0x0001_0000;

/// Read-only reader for one service name.
#[derive(Clone, Debug)]
pub struct ScmStateReader {
    service_name: String,
}

impl ScmStateReader {
    /// Creates a reader for the given service name.
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
        }
    }

    /// Creates a reader for the official WinDivert service.
    #[must_use]
    pub fn windivert() -> Self {
        Self::new(WINDIVERT_SERVICE_NAME)
    }
}

impl Default for ScmStateReader {
    fn default() -> Self {
        Self::windivert()
    }
}

impl StateReader for ScmStateReader {
    fn read(&self) -> Result<ServiceObservation, String> {
        let manager = ScmHandle::open_manager()?;
        let name = wide(&self.service_name);
        // SAFETY: the manager handle is live and the name is NUL-terminated.
        let service = unsafe {
            OpenServiceW(
                manager.0,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        if service.is_null() {
            let code = std::io::Error::last_os_error();
            if code.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Ok(ServiceObservation::new(WindivertState::Absent));
            }
            return Err(format!(
                "OpenServiceW({}) failed: {code}",
                self.service_name
            ));
        }
        let service = ServiceHandle(service);
        // SAFETY: the buffer is zero-initialised for this exact structure and
        // the service handle is live.
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0);
        let mut needed = 0u32;
        // SAFETY: the output buffer and its length match the requested
        // information class.
        let queried = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                &mut status as *mut _ as *mut u8,
                size,
                &mut needed,
            )
        };
        if queried == 0 {
            return Err(format!(
                "QueryServiceStatusEx({}) failed: {}",
                self.service_name,
                std::io::Error::last_os_error()
            ));
        }
        let state = map_state(status.dwCurrentState)?;
        let (start_type, image_path, raw_start_type) = read_config(service.0, &self.service_name)?;
        Ok(ServiceObservation {
            state,
            start_type,
            image_path: Some(image_path),
            raw_start_type,
        })
    }
}

/// Bounded SCM restorer for the foreign WinDivert service.
///
/// It can start or stop the journaled service. When the pre-window baseline
/// is `Absent` and the currently registered image path verifies as the
/// window install-root SYS, it stops and deletes that window-created service
/// so a clean machine is clean again. A service whose start type or image
/// path no longer matches the journal, a present service with a foreign image
/// path, or a service the window apparently removed, is reported as a
/// refusal: recreating a driver service or deleting foreign files is never
/// part of a window.
#[derive(Clone, Debug)]
pub struct ScmRestorer {
    service_name: String,
    timeout: Duration,
    /// Canonical path of the window install-root `WinDivert64.sys`: the only
    /// image path a verified delete accepts. `None` (the default) disables
    /// the delete path and every `Absent`-baseline mismatch is a refusal.
    window_sys: Option<PathBuf>,
}

impl ScmRestorer {
    /// Creates a restorer for one service name.
    #[must_use]
    pub fn new(service_name: impl Into<String>, timeout: Duration) -> Self {
        Self {
            service_name: service_name.into(),
            timeout,
            window_sys: None,
        }
    }

    /// Creates a restorer for the official WinDivert service.
    #[must_use]
    pub fn windivert(timeout: Duration) -> Self {
        Self::new(WINDIVERT_SERVICE_NAME, timeout)
    }

    /// Enables the verified delete path for a window-created service.
    ///
    /// `window_sys` must be the canonical path of the `WinDivert64.sys` the
    /// window install copied into its install root; a present service is
    /// deleted only when its registered image path names exactly this file.
    #[must_use]
    pub fn with_window_sys(mut self, window_sys: PathBuf) -> Self {
        self.window_sys = Some(window_sys);
        self
    }
}

impl StateRestorer for ScmRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        let before = ScmStateReader::new(self.service_name.clone()).read()?;
        let make = |action: RestoreAction,
                    before: &ServiceObservation,
                    after: ServiceObservation,
                    attempts: u32,
                    error: Option<String>| RestoreOutcome {
            service: self.service_name.clone(),
            action,
            before: before.clone(),
            after,
            attempts,
            error,
        };
        if before.state == baseline.state && before.config_matches(baseline) {
            return Ok(make(RestoreAction::None, &before, before.clone(), 0, None));
        }
        if baseline.state == WindivertState::Absent {
            return Ok(self.delete_window_created(&before));
        }
        if before.state == WindivertState::Absent {
            return Ok(make(
                RestoreAction::Refused,
                &before,
                before.clone(),
                0,
                Some(format!(
                    "the journaled service '{}' is no longer registered; it cannot be recreated without foreign files",
                    self.service_name
                )),
            ));
        }
        if !before.config_matches(baseline) {
            return Ok(make(
                RestoreAction::Refused,
                &before,
                before.clone(),
                0,
                Some(format!(
                    "the service config changed (start type '{}' -> '{}', image path '{}' -> '{}'); a foreign driver is never rewritten",
                    baseline.start_type,
                    before.start_type,
                    baseline.image_path.as_deref().unwrap_or("absent"),
                    before.image_path.as_deref().unwrap_or("absent"),
                )),
            ));
        }
        let want_running = baseline.state == WindivertState::Running;
        let action = if want_running {
            RestoreAction::Start
        } else {
            RestoreAction::Stop
        };
        if let Err(message) = self.change_state(want_running) {
            // Report the observation after the attempt even on failure; the
            // caller attaches the journal and never publishes a pass.
            let after = ScmStateReader::new(self.service_name.clone())
                .read()
                .unwrap_or_else(|_| before.clone());
            return Ok(make(
                RestoreAction::Failed,
                &before,
                after,
                0,
                Some(message),
            ));
        }
        let (after, attempts) = self.wait_for(baseline)?;
        let reached = after.state == baseline.state && after.config_matches(baseline);
        Ok(make(
            if reached {
                action
            } else {
                RestoreAction::Failed
            },
            &before,
            after,
            attempts,
            if reached {
                None
            } else {
                Some(
                    "the service did not reach the journaled state before the restore timeout"
                        .to_owned(),
                )
            },
        ))
    }
}

impl ScmRestorer {
    /// Stops and deletes a window-created service, or refuses untouched.
    ///
    /// The caller guarantees the pre-window baseline is `Absent` while a
    /// service is registered now. Only an image path that verifies as the
    /// window install-root SYS may be removed: anything else is a foreign
    /// service and is left alone with the journal attached.
    fn delete_window_created(&self, before: &ServiceObservation) -> RestoreOutcome {
        let make = |action: RestoreAction,
                    before: &ServiceObservation,
                    after: ServiceObservation,
                    attempts: u32,
                    error: Option<String>| RestoreOutcome {
            service: self.service_name.clone(),
            action,
            before: before.clone(),
            after,
            attempts,
            error,
        };
        let expected = match &self.window_sys {
            Some(expected) => expected,
            None => {
                return make(
                    RestoreAction::Refused,
                    before,
                    before.clone(),
                    0,
                    Some(
                        "the service was absent before the window and is present now; \
                         no verified install-root SYS path was supplied, so the window \
                         cannot prove it created this service and refuses to delete it; \
                         manual restore is required"
                            .to_owned(),
                    ),
                );
            }
        };
        let current = before.image_path.as_deref().unwrap_or("");
        if !image_path_matches_window_sys(current, expected) {
            return make(
                RestoreAction::Refused,
                before,
                before.clone(),
                0,
                Some(format!(
                    "the service was absent before the window and is present now with image path \
                     '{}'; expected the window install-root SYS '{}'; a foreign service is never \
                     deleted, manual restore is required",
                    sanitize(current),
                    sanitize(&expected.to_string_lossy()),
                )),
            );
        }
        if before.state == WindivertState::Running {
            if let Err(message) = self.change_state(false) {
                let after = ScmStateReader::new(self.service_name.clone())
                    .read()
                    .unwrap_or_else(|_| before.clone());
                return make(RestoreAction::Failed, before, after, 0, Some(message));
            }
            if let Err(message) = self.wait_for_stopped() {
                let after = ScmStateReader::new(self.service_name.clone())
                    .read()
                    .unwrap_or_else(|_| before.clone());
                return make(RestoreAction::Failed, before, after, 0, Some(message));
            }
        }
        let attempts = u32::from(before.state == WindivertState::Running);
        if let Err(message) = self.delete_service() {
            let after = ScmStateReader::new(self.service_name.clone())
                .read()
                .unwrap_or_else(|_| before.clone());
            return make(
                RestoreAction::Failed,
                before,
                after,
                attempts,
                Some(message),
            );
        }
        let after = ScmStateReader::new(self.service_name.clone())
            .read()
            .unwrap_or_else(|_| before.clone());
        if after.state == WindivertState::Absent {
            make(RestoreAction::Delete, before, after, attempts, None)
        } else {
            make(
                RestoreAction::Failed,
                before,
                after,
                attempts,
                Some(
                    "the window-created service was deleted but is still registered; \
                     manual restore is required"
                        .to_owned(),
                ),
            )
        }
    }

    /// Deletes the registered service entry; the caller verified provenance.
    fn delete_service(&self) -> Result<(), String> {
        let manager = ScmHandle::open_manager()?;
        let name = wide(&self.service_name);
        // SAFETY: the manager handle is live and the name is NUL-terminated.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), DELETE_ACCESS) };
        if service.is_null() {
            return Err(format!(
                "OpenServiceW({}) for delete failed: {}",
                self.service_name,
                std::io::Error::last_os_error()
            ));
        }
        let service = ServiceHandle(service);
        // SAFETY: the service handle is live with delete access.
        let deleted = unsafe { DeleteService(service.0) };
        if deleted == 0 {
            return Err(format!(
                "DeleteService({}) failed: {}",
                self.service_name,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Waits until the service no longer reports `Running`.
    fn wait_for_stopped(&self) -> Result<(), String> {
        let reader = ScmStateReader::new(self.service_name.clone());
        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            let observed = reader.read()?;
            if observed.state != WindivertState::Running {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(
                    "the window-created service did not stop before the restore timeout".to_owned(),
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    fn change_state(&self, running: bool) -> Result<(), String> {
        let manager = ScmHandle::open_manager()?;
        let name = wide(&self.service_name);
        let access = SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
        // SAFETY: the manager handle is live and the name is NUL-terminated.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
        if service.is_null() {
            return Err(format!(
                "OpenServiceW({}) for restore failed: {}",
                self.service_name,
                std::io::Error::last_os_error()
            ));
        }
        let service = ServiceHandle(service);
        if running {
            // SAFETY: the service handle is live and no arguments are passed.
            let started = unsafe { StartServiceW(service.0, 0, null()) };
            if started == 0 {
                return Err(format!(
                    "StartServiceW({}) failed: {}",
                    self.service_name,
                    std::io::Error::last_os_error()
                ));
            }
        } else {
            // SAFETY: the output structure is zero-initialised for this exact
            // API and the service handle is live.
            let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            let stopped = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
            if stopped == 0 {
                return Err(format!(
                    "ControlService(STOP, {}) failed: {}",
                    self.service_name,
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }

    fn wait_for(&self, baseline: &ServiceObservation) -> Result<(ServiceObservation, u32), String> {
        let reader = ScmStateReader::new(self.service_name.clone());
        let deadline = Instant::now() + self.timeout;
        let mut attempts = 0u32;
        loop {
            attempts = attempts.saturating_add(1);
            let observed = reader.read()?;
            let reached = observed.state == baseline.state
                && (baseline.state == WindivertState::Absent || observed.config_matches(baseline));
            if reached || Instant::now() >= deadline {
                return Ok((observed, attempts));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// Reads the service start type and image path without changing the service.
fn read_config(
    service: *mut c_void,
    name: &str,
) -> Result<(ServiceStartType, String, Option<u32>), String> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with size zero is the documented size query.
    let ok = unsafe { QueryServiceConfigW(service, null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(format!(
            "QueryServiceConfigW({name}) returned success with a zero-length buffer"
        ));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(format!("QueryServiceConfigW({name}) failed: {error}"));
    }
    if needed == 0 {
        return Err(format!(
            "QueryServiceConfigW({name}) reported an empty buffer"
        ));
    }
    // The struct contains wide pointers and u32 fields, so an 8-byte-aligned
    // buffer is sufficient; strings referenced by the struct live inside it.
    let words = (needed as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let pointer = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: the buffer is aligned, large enough for the reported size, and
    // the service handle is live. The returned pointers stay valid until
    // `buffer` is dropped, after the strings are copied.
    let ok = unsafe { QueryServiceConfigW(service, pointer, needed, &mut needed) };
    if ok == 0 {
        return Err(format!(
            "QueryServiceConfigW({name}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the query succeeded and initialised the structure at `pointer`.
    let config = unsafe { &*pointer };
    let start_type = ServiceStartType::from_raw(config.dwStartType);
    let raw_start_type = Some(config.dwStartType);
    // SAFETY: the pointer belongs to the query buffer and is NUL-terminated
    // by the SCM; the bounded copy stays inside MAX_IMAGE_PATH_WIDE.
    let image_path = if config.lpBinaryPathName.is_null() {
        String::new()
    } else {
        unsafe { wide_string(config.lpBinaryPathName) }
    };
    Ok((start_type, sanitize(&image_path), raw_start_type))
}

/// True when a registered SCM image path names exactly the window
/// install-root SYS.
///
/// The comparison canonicalizes the spellings the same file can legitimately
/// be registered with, then compares ASCII case-insensitively with unified
/// separators. A path with trailing arguments, an empty path, a relative
/// path, a different file or any other spelling fails closed: the delete path
/// refuses instead of guessing.
fn image_path_matches_window_sys(image_path: &str, window_sys: &Path) -> bool {
    let Some(current) = canonical_image_path(image_path) else {
        return false;
    };
    let normalize = |value: &str| value.to_ascii_lowercase().replace('/', "\\");
    normalize(&current) == normalize(&window_sys.to_string_lossy())
}

/// Extracts the executable path from one SCM image-path spelling.
///
/// Accepted spellings are the ones the SCM and the service configuration can
/// produce for the same file: an optional pair of surrounding quotes, the NT
/// prefixes `\??\` and `\DosDevices\`, the Win32 verbatim prefix `\\?\`, `/`
/// instead of `\`, and any case. Prefixes may be nested. An empty value or
/// one without a drive letter cannot name the file and returns None; anything
/// after the path (such as trailing arguments) keeps its bytes, so the later
/// comparison never matches. Short (8.3) names are deliberately not expanded:
/// the installer registers the long install-root path, so an 8.3 spelling is a
/// different registration and must not be deleted.
fn canonical_image_path(image_path: &str) -> Option<String> {
    let mut current = image_path.trim();
    if current.len() >= 2 && current.starts_with('"') && current.ends_with('"') {
        current = &current[1..current.len() - 1];
    }
    let mut current = current.trim();
    loop {
        let stripped = [r"\\??\", r"\??\", r"\\?\", r"\DosDevices\"]
            .iter()
            .find_map(|prefix| current.strip_prefix(prefix));
        match stripped {
            Some(rest) => current = rest,
            None => break,
        }
    }
    let current = current.trim();
    // A drive-letter path is required: an NT-only or relative value cannot
    // name the install-root file the installer registered.
    if current.as_bytes().get(1) != Some(&b':') {
        return None;
    }
    Some(current.to_owned())
}

fn map_state(state: u32) -> Result<WindivertState, String> {
    match state {
        SERVICE_RUNNING => Ok(WindivertState::Running),
        SERVICE_STOPPED
        | SERVICE_START_PENDING
        | SERVICE_STOP_PENDING
        | SERVICE_PAUSED
        | SERVICE_PAUSE_PENDING
        | SERVICE_CONTINUE_PENDING => Ok(WindivertState::NotRunning),
        other => Err(format!("unexpected WinDivert service state {other}")),
    }
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Copies one NUL-terminated SCM wide string with a hard bound.
///
/// # Safety
///
/// `pointer` must point to a NUL-terminated `u16` sequence of at most
/// `MAX_IMAGE_PATH_WIDE` elements.
unsafe fn wide_string(pointer: *const u16) -> String {
    let mut length = 0usize;
    while length < MAX_IMAGE_PATH_WIDE && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, length) })
}

struct ScmHandle(*mut c_void);

impl ScmHandle {
    fn open_manager() -> Result<Self, String> {
        // SAFETY: a null machine and database ask for the local SCM; the handle
        // is checked before use.
        let handle = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if handle.is_null() {
            return Err(format!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self(handle))
    }
}

impl Drop for ScmHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by OpenSCManagerW and closes once.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

struct ServiceHandle(*mut c_void);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by OpenServiceW and closes once.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{image_path_matches_window_sys, map_state, wide, wide_string};
    use crate::state::{
        RestoreAction, ServiceObservation, StateReader, StateRestorer, WindivertState,
    };
    use std::path::PathBuf;
    use std::time::Duration;
    use windows_sys::Win32::System::Services::{
        SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
    };

    #[test]
    fn service_states_map_to_the_journal_vocabulary() {
        assert_eq!(map_state(SERVICE_RUNNING), Ok(WindivertState::Running));
        assert_eq!(map_state(SERVICE_STOPPED), Ok(WindivertState::NotRunning));
        assert_eq!(
            map_state(SERVICE_START_PENDING),
            Ok(WindivertState::NotRunning)
        );
        assert_eq!(map_state(SERVICE_PAUSED), Ok(WindivertState::NotRunning));
        assert!(map_state(99).is_err());
    }

    #[test]
    fn window_sys_match_is_exact_and_fail_closed() {
        let expected = PathBuf::from(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys");
        // Every spelling the SCM can report for the same file matches:
        // unquoted, quoted, NT-prefixed (`\??\`, `\\??\`, `\DosDevices\`), the
        // Win32 verbatim prefix (`\\?\`), mixed case and forward slashes.
        for image in [
            r"C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r#""C:\Program Files\AdaptiveDPI\WinDivert64.sys""#,
            r"\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\DosDevices\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\\?\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r#""\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys""#,
            r"c:\program files\adaptiveDPI\windivert64.SYS",
            "C:/Program Files/AdaptiveDPI/WinDivert64.sys",
        ] {
            assert!(
                image_path_matches_window_sys(image, &expected),
                "should match: {image}"
            );
        }
        // Anything else refuses: a foreign directory, a nested copy, trailing
        // arguments, a relative path, an 8.3 alias, an empty path or a
        // different file must never be deleted.
        for image in [
            r"C:\Users\Roman\Desktop\zapret-discord-youtube-1.10.4\bin\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\payload\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\WinDivert64.sys --quiet",
            r"Program Files\AdaptiveDPI\WinDivert64.sys",
            r"C:\PROGRA~1\AdaptiveDPI\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\WinDivert32.sys",
            r"C:\Program Files\AdaptiveDPI",
            "",
            "   ",
        ] {
            assert!(
                !image_path_matches_window_sys(image, &expected),
                "must refuse: {image:?}"
            );
        }
    }

    #[test]
    fn absent_baseline_with_real_scm_never_mutates_without_a_verified_match() {
        // Production restorer against the real SCM. The expected SYS path is
        // deliberately bogus, so no registered service can verify as
        // window-created: the outcome is `None` (already absent) or
        // `Refused` (present but foreign), and the service is untouched.
        // Read-only when absent; refusal performs no start/stop/delete.
        let restorer = super::ScmRestorer::windivert(Duration::from_secs(1)).with_window_sys(
            PathBuf::from(r"C:\Program Files\AdaptiveDPI-NoSuchWindow\WinDivert64.sys"),
        );
        let baseline = ServiceObservation::new(WindivertState::Absent);
        let before = super::ScmStateReader::windivert()
            .read()
            .expect("the SCM state must be readable");
        let outcome = restorer.restore(&baseline).expect("restore reads");
        assert!(
            matches!(outcome.action, RestoreAction::None | RestoreAction::Refused),
            "unexpected action {:?}: {}",
            outcome.action,
            outcome.error.as_deref().unwrap_or("")
        );
        assert!(outcome.error.is_none() || outcome.action == RestoreAction::Refused);
        let reread = super::ScmStateReader::windivert()
            .read()
            .expect("the SCM state must be readable");
        assert_eq!(reread.state, before.state);
        assert!(reread.config_matches(&before));
        if before.state == WindivertState::Absent {
            assert_eq!(outcome.action, RestoreAction::None);
        } else {
            assert_eq!(outcome.action, RestoreAction::Refused);
        }
    }

    #[test]
    fn scm_image_paths_are_copied_with_a_bound() {
        let expected = "C:\\Windows\\System32\\drivers\\WinDivert64.sys";
        let mut value = wide(expected);
        // SAFETY: `value` is a NUL-terminated u16 slice.
        assert_eq!(unsafe { wide_string(value.as_ptr()) }, expected);
        value[0] = 0;
        // SAFETY: `value` is a NUL-terminated u16 slice.
        assert_eq!(unsafe { wide_string(value.as_ptr()) }, "");
    }
}
