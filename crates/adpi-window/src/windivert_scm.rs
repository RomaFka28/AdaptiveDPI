//! Read-only WinDivert service state through the local SCM.
//!
//! No service is created, started, stopped or deleted here. A missing service
//! is the observable `Absent` state; any other API failure is an error so the
//! window never journals a guessed baseline. State, start type and image path
//! are read with `QueryServiceStatusEx` plus `QueryServiceConfigW` on the
//! same already-open service handle.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatusEx, StartServiceW, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP, SERVICE_PAUSED,
    SERVICE_PAUSE_PENDING, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

use crate::state::{
    RestoreAction, RestoreOutcome, ServiceObservation, ServiceStartType, StateReader,
    StateRestorer, WindivertState,
};
use crate::text::sanitize;

pub use crate::state::WINDIVERT_SERVICE_NAME;

/// Maximum wide characters read from an SCM image path.
const MAX_IMAGE_PATH_WIDE: usize = 32 * 1024;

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
        let (start_type, image_path, raw_start_types) = read_config(service.0, &self.service_name)?;
        Ok(ServiceObservation {
            state,
            start_type,
            image_path: Some(image_path),
            raw_start_types,
        })
    }
}

/// Bounded SCM restorer for the foreign WinDivert service.
///
/// It can only start or stop the journaled service. A service whose start
/// type or image path no longer matches the journal, or a service the window
/// apparently removed, is reported as a refusal: recreating a driver service
/// or deleting foreign files is never part of a window.
#[derive(Clone, Debug)]
pub struct ScmRestorer {
    service_name: String,
    timeout: Duration,
}

impl ScmRestorer {
    /// Creates a restorer for one service name.
    #[must_use]
    pub fn new(service_name: impl Into<String>, timeout: Duration) -> Self {
        Self {
            service_name: service_name.into(),
            timeout,
        }
    }

    /// Creates a restorer for the official WinDivert service.
    #[must_use]
    pub fn windivert(timeout: Duration) -> Self {
        Self::new(WINDIVERT_SERVICE_NAME, timeout)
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
            return Ok(make(
                RestoreAction::Refused,
                &before,
                before.clone(),
                0,
                Some(
                    "the service was absent before the window and is present now; the window never deletes or rewrites a service it did not journal"
                        .to_owned(),
                ),
            ));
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
) -> Result<(ServiceStartType, String, BTreeMap<String, u32>), String> {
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
    let mut raw_start_types = BTreeMap::new();
    if start_type == ServiceStartType::Unknown {
        raw_start_types.insert("dwStartType".to_owned(), config.dwStartType);
    }
    // SAFETY: the pointer belongs to the query buffer and is NUL-terminated
    // by the SCM; the bounded copy stays inside MAX_IMAGE_PATH_WIDE.
    let image_path = if config.lpBinaryPathName.is_null() {
        String::new()
    } else {
        unsafe { wide_string(config.lpBinaryPathName) }
    };
    Ok((start_type, sanitize(&image_path), raw_start_types))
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
    use super::{map_state, wide, wide_string};
    use crate::state::WindivertState;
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
