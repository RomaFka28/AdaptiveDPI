//! Read-only WinDivert service state through the local SCM.
//!
//! No service is created, started, stopped or deleted here. A missing service
//! is the observable `Absent` state; any other API failure is an error so the
//! window never journals a guessed baseline.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null;

use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING, SERVICE_PAUSED, SERVICE_PAUSE_PENDING,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
    SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

use crate::state::{StateReader, WindivertState};

/// SCM service name of the official WinDivert driver service.
pub const WINDIVERT_SERVICE_NAME: &str = "WinDivert";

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
    fn read(&self) -> Result<WindivertState, String> {
        let manager = ScmHandle::open_manager()?;
        let name = wide(&self.service_name);
        // SAFETY: the manager handle is live and the name is NUL-terminated.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if service.is_null() {
            let code = std::io::Error::last_os_error();
            if code.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Ok(WindivertState::Absent);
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
        map_state(status.dwCurrentState)
    }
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
    use super::map_state;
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
}
