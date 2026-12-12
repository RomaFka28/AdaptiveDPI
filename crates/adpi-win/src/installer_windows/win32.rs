//! Registry, IO and guard helpers for the Windows installer.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, MoveFileExW, WriteFile, FILE_ATTRIBUTE_REPARSE_POINT,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegQueryValueExW, RegSetValueExW, HKEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE,
};

use crate::service_manager::ServiceControlError;

pub(super) fn set_registry_string(
    hkey: HKEY,
    name: &str,
    value: &str,
) -> Result<(), ServiceControlError> {
    let name = wide_str(name);
    let mut data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = data.len() * size_of::<u16>();
    // SAFETY: the name and data buffers are valid for the call; the data is
    // UTF-16 with a terminating NUL and the byte count matches.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            name.as_ptr(),
            0,
            REG_SZ,
            data.as_mut_ptr().cast::<u8>(),
            bytes as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(registry_error("RegSetValueExW", status));
    }
    Ok(())
}

pub(super) fn set_registry_dword(
    hkey: HKEY,
    name: &str,
    value: u32,
) -> Result<(), ServiceControlError> {
    let name = wide_str(name);
    let data = value.to_le_bytes();
    // SAFETY: the name and four data bytes are valid for the call.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            name.as_ptr(),
            0,
            REG_DWORD,
            data.as_ptr(),
            data.len() as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(registry_error("RegSetValueExW", status));
    }
    Ok(())
}

pub(super) fn registry_string(hkey: HKEY, name: &str) -> Result<String, ServiceControlError> {
    registry_string_of_type(hkey, name, false)
}

/// Reads a REG_SZ value, optionally also accepting REG_EXPAND_SZ.
pub(super) fn registry_string_of_type(
    hkey: HKEY,
    name: &str,
    expandable: bool,
) -> Result<String, ServiceControlError> {
    let name = wide_str(name);
    let mut value_type: REG_VALUE_TYPE = 0;
    let mut size = 0u32;
    // SAFETY: a null data buffer asks for the required size only.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            null(),
            &mut value_type,
            null_mut(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(registry_error("RegQueryValueExW", status));
    }
    let supported = value_type == REG_SZ || (expandable && value_type == REG_EXPAND_SZ);
    if !supported || size == 0 {
        return Err(io_error(
            "the registry value is not a supported string type".to_owned(),
        ));
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: the buffer has exactly the size requested above.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(registry_error("RegQueryValueExW", status));
    }
    let words: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&words);
    Ok(text.trim_end_matches('\0').to_owned())
}

pub(super) fn write_bytes(handle: HANDLE, bytes: &[u8]) -> Result<(), ServiceControlError> {
    let mut written = 0u32;
    // SAFETY: the buffer is valid for the call and the handle is open for
    // writing.
    let written_ok = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    if written_ok == 0 || written as usize != bytes.len() {
        return Err(io_error("WriteFile failed for owner.sid"));
    }
    Ok(())
}

pub(super) fn flush(handle: HANDLE) -> Result<(), ServiceControlError> {
    // SAFETY: the handle is open for writing.
    if unsafe { FlushFileBuffers(handle) } == 0 {
        return Err(io_error("FlushFileBuffers failed for owner.sid"));
    }
    Ok(())
}

pub(super) fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub(super) fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Registers the file for deletion on the next reboot.
///
/// MoveFileExW with MOVEFILE_DELAY_UNTIL_REBOOT writes a pending rename into
/// the registry and a null destination means "delete";
/// MOVEFILE_WRITE_THROUGH flushes that write before the call returns.
/// Administrator rights are required because the pending operations live
/// under HKLM.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] with the Win32 code when the
/// registration is rejected.
pub fn schedule_delete_on_reboot(path: &Path) -> Result<(), ServiceControlError> {
    let path_wide = wide_path(path);
    // SAFETY: the name is NUL-terminated and lives until the call returns; a
    // null destination with MOVEFILE_DELAY_UNTIL_REBOOT means "delete on
    // reboot", and MOVEFILE_WRITE_THROUGH makes the registry write durable.
    let scheduled = unsafe {
        MoveFileExW(
            path_wide.as_ptr(),
            null(),
            MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_WRITE_THROUGH,
        )
    };
    if scheduled == 0 {
        return Err(win32_error("MoveFileExW", path));
    }
    Ok(())
}

pub(super) fn sid_to_string(sid: PSID) -> Result<String, ServiceControlError> {
    let mut raw = null_mut();
    // SAFETY: the SID is valid for the call and the string is released below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut raw) == 0 {
            return Err(win32_error("ConvertSidToStringSidW", Path::new("<sid>")));
        }
        let mut length = 0usize;
        while *raw.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(raw, length));
        LocalFree(raw.cast::<c_void>() as HLOCAL);
        Ok(value)
    }
}

pub(super) fn io_error(message: impl Into<String>) -> ServiceControlError {
    ServiceControlError::Io(message.into())
}

pub(super) fn record_error(message: impl Into<String>) -> ServiceControlError {
    ServiceControlError::InstallRecord(message.into())
}

pub(super) fn win32_error(operation: &str, path: &Path) -> ServiceControlError {
    // SAFETY: GetLastError takes no arguments.
    let code = unsafe { GetLastError() };
    io_error(format!(
        "{operation} failed for {} with Win32 error {code}",
        path.display()
    ))
}

pub(super) fn registry_error(operation: &str, code: WIN32_ERROR) -> ServiceControlError {
    io_error(format!("{operation} failed with Win32 error {code}"))
}

pub(super) struct OwnedSecurityDescriptor(pub(super) PSECURITY_DESCRIPTOR);

impl OwnedSecurityDescriptor {
    pub(super) fn from_sddl(sddl: &str) -> Result<Self, ServiceControlError> {
        let sddl = wide_str(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut size = 0u32;
        // SAFETY: the SDDL is NUL-terminated; the descriptor is allocated by
        // advapi32 and released in Drop.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION,
                &mut descriptor,
                &mut size,
            )
        };
        if converted == 0 {
            return Err(io_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed",
            ));
        }
        Ok(Self(descriptor))
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the descriptor was allocated by advapi32 and is freed once.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

pub(super) struct OwnedDescriptor(pub(super) PSECURITY_DESCRIPTOR);

impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the descriptor was allocated by GetNamedSecurityInfoW and
            // is freed once.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

pub(super) struct FileGuard(pub(super) HANDLE);

impl Drop for FileGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: the guard owns the handle and closes it once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub(super) struct KeyGuard(pub(super) HKEY);

impl Drop for KeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the key handle and closes it once.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

pub(super) fn is_plain_directory(path: &Path) -> Result<bool, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    Ok(metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

pub(super) fn require_regular_file_path(
    path: &Path,
    label: &str,
) -> Result<(), ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        io_error(format!(
            "{label} {} is unavailable: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(format!(
            "{label} {} must be a regular file without reparse points",
            path.display()
        )));
    }
    Ok(())
}
