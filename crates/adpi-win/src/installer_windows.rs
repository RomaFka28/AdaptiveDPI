//! Windows host for the installer: ACLs, owner.sid and the Event Log source.
//!
//! Directories are created with an explicit protected DACL, so nothing is
//! inherited from a broad parent such as the program files root. The
//! interactive user keeps read access where the CLI needs it, while every
//! write right stays with SYSTEM and Administrators.
//!
//! `owner.sid` is created through a temporary file with the same protected
//! DACL, sealed to the Administrators owner required by
//! [crate::owner_file::OwnerFilePolicy::default], flushed and then renamed.
//! A non-elevated process cannot set that owner, so the helper fails with
//! [ServiceControlError::AdminRequired] and removes the temporary file.
//!
//! The Event Log source lives at the fixed key
//! `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI`.
//! An existing key is never adopted: unregister removes it only when its
//! `EventMessageFile` points at this product's service binary.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl, SetFileSecurityW,
    ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FlushFileBuffers, MoveFileExW, WriteFile, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

use crate::installer::{validated_owner_sid, PRODUCT_NAME, SERVICE_BINARY_FILE};
use crate::service_manager::{Scm, ServiceControlError};
use crate::service_manager_windows::WindowsScm;

pub use crate::owner_file::MAX_OWNER_SID_BYTES;

/// Protected DACL for the install root.
///
/// SYSTEM and Administrators own every right; BUILTIN\Users may only read and
/// execute the installed binary. The prefix `P` blocks inheritance from the
/// program files root.
pub const INSTALL_ROOT_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// Protected DACL for the data root.
///
/// Configuration and state are readable by BUILTIN\Users because the CLI must
/// open `owner.sid`; every write right stays with SYSTEM and Administrators.
pub const DATA_ROOT_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// Full Event Log source key.
pub const EVENT_LOG_SOURCE_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

/// Event Log source key relative to HKLM.
pub const EVENT_LOG_SOURCE_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

const EVENT_MESSAGE_FILE_VALUE: &str = "EventMessageFile";
const TYPES_SUPPORTED_VALUE: &str = "TypesSupported";
const EVENT_LOG_TYPES: u32 = 7; // error | warning | information

/// One allow-ACE read back from a path DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathAce {
    /// Trustee SID in canonical text form.
    pub sid: String,
    /// Raw access mask.
    pub mask: u32,
}

/// Owner, DACL and inheritance state of a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSecurity {
    /// Owner SID in canonical text form.
    pub owner_sid: String,
    /// Allow-ACEs in DACL order.
    pub aces: Vec<PathAce>,
    /// True when the DACL does not inherit ACEs from its parent.
    pub protected: bool,
}

/// Creates a directory with exactly the given protected DACL.
///
/// The path must not exist: an existing directory, file or reparse point is
/// never adopted, so an installer cannot take over someone else's tree.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the path exists, the descriptor is
/// invalid, the parent is missing or the API fails.
pub fn create_secured_directory(path: &Path, sddl: &str) -> Result<(), ServiceControlError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                path.display()
            )))
        }
        Ok(_) => {
            return Err(io_error(format!(
                "{} already exists; refusing to adopt it",
                path.display()
            )))
        }
    }

    let descriptor = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path_wide = wide_path(path);
    // SAFETY: the path is NUL-terminated and the SECURITY_ATTRIBUTES and its
    // descriptor live until the call returns.
    let created = unsafe { CreateDirectoryW(path_wide.as_ptr(), &attributes) };
    if created == 0 {
        return Err(win32_error("CreateDirectoryW", path));
    }

    // Verify what was created instead of trusting the path string.
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let _ = std::fs::remove_dir(path);
        return Err(io_error(format!(
            "{} is not a plain directory after creation",
            path.display()
        )));
    }
    Ok(())
}

/// Applies a DACL from an SDDL string to an existing path.
///
/// Used by the installer tests to simulate a tampered descriptor; the install
/// path itself applies DACLs atomically at creation.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the SDDL is invalid or the DACL
/// cannot be applied.
pub fn set_dacl_sddl(path: &Path, sddl: &str) -> Result<(), ServiceControlError> {
    let descriptor = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let path_wide = wide_path(path);
    // SAFETY: the path is NUL-terminated and the descriptor is valid for the
    // duration of the call.
    let applied =
        unsafe { SetFileSecurityW(path_wide.as_ptr(), DACL_SECURITY_INFORMATION, descriptor.0) };
    if applied == 0 {
        return Err(win32_error("SetFileSecurityW", path));
    }
    Ok(())
}

/// Reads the owner, allow-ACEs and protection flag of a path.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the descriptor cannot be read or
/// contains an ACE type this helper does not model.
pub fn read_path_security(path: &Path) -> Result<PathSecurity, ServiceControlError> {
    let path_wide = wide_path(path);
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();

    // SAFETY: the path is NUL-terminated; the returned descriptor is released
    // by the guard below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io_error(format!(
            "GetNamedSecurityInfoW failed for {} with Win32 error {status}",
            path.display()
        )));
    }
    let _descriptor = OwnedDescriptor(descriptor);
    if owner.is_null() || dacl.is_null() {
        return Err(io_error(format!(
            "{} has no owner or no DACL",
            path.display()
        )));
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: the descriptor is valid until the guard drops.
    let controlled =
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    if controlled == 0 {
        return Err(win32_error("GetSecurityDescriptorControl", path));
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: the DACL is valid until the descriptor guard drops.
    let sized = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if sized == 0 {
        return Err(win32_error("GetAclInformation", path));
    }

    let mut aces = Vec::with_capacity(info.AceCount as usize);
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: index is within AceCount and the DACL outlives the loop.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(win32_error("GetAce", path));
        }
        // SAFETY: the ACE header is shared by every ACE type; mask and SID are
        // read only for plain allow-ACEs.
        let ace = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
        if u32::from(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Err(io_error(format!(
                "{} contains ACE type {} which is not modelled",
                path.display(),
                ace.Header.AceType
            )));
        }
        let sid = std::ptr::addr_of!(ace.SidStart).cast::<c_void>() as PSID;
        aces.push(PathAce {
            sid: sid_to_string(sid)?,
            mask: ace.Mask,
        });
    }

    Ok(PathSecurity {
        owner_sid: sid_to_string(owner)?,
        aces,
        protected: control & SE_DACL_PROTECTED != 0,
    })
}

/// Builds the protected DACL for `owner.sid`.
///
/// The owner is Administrators so [crate::owner_file::read_owner_sid] accepts
/// the file under the default policy; SYSTEM and Administrators may write it,
/// and the interactive user may only read it.
#[must_use]
pub fn owner_sid_sddl(user_sid: &str) -> String {
    format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{user_sid})")
}

/// Validates an owner.sid value before any file is created.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the value exceeds
/// [MAX_OWNER_SID_BYTES], and forwards the SID policy error from
/// [crate::installer::validated_owner_sid] (a service or broad account is not
/// an interactive user).
pub fn validate_owner_sid_value(sid: &str) -> Result<String, ServiceControlError> {
    let trimmed = sid.trim();
    if trimmed.len() as u64 > MAX_OWNER_SID_BYTES {
        return Err(io_error(format!(
            "owner SID is {} bytes; the limit is {MAX_OWNER_SID_BYTES}",
            trimmed.len()
        )));
    }
    validated_owner_sid(trimmed)
}

/// Writes `owner.sid` atomically with the protected installer DACL.
///
/// # Errors
///
/// - [ServiceControlError::Io] when the value is invalid, the file already
///   exists or the file system operation fails.
/// - [ServiceControlError::AdminRequired] when the process cannot seal the
///   file owner to Administrators.
pub fn write_owner_sid_file(path: &Path, sid: &str) -> Result<(), ServiceControlError> {
    let sid = validate_owner_sid_value(sid)?;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                path.display()
            )))
        }
        Ok(_) => {
            return Err(io_error(format!(
                "{} already exists; refusing to overwrite it",
                path.display()
            )))
        }
    }

    let temporary = path.with_file_name(format!("owner.sid.tmp-{}", std::process::id()));
    let descriptor = OwnedSecurityDescriptor::from_sddl(&owner_sid_sddl(&sid))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let temporary_wide = wide_path(&temporary);
    // SAFETY: the path is NUL-terminated and the attributes live until return.
    let handle = unsafe {
        CreateFileW(
            temporary_wide.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: GetLastError takes no arguments.
        let code = unsafe { GetLastError() };
        let error = if code == ERROR_INVALID_OWNER || code == ERROR_PRIVILEGE_NOT_HELD {
            ServiceControlError::AdminRequired
        } else {
            io_error(format!(
                "CreateFileW failed for {} with Win32 error {code}",
                temporary.display()
            ))
        };
        return Err(error);
    }
    let guard = FileGuard(handle);

    let written = write_bytes(handle, sid.as_bytes()).and_then(|()| flush(handle));
    if let Err(error) = written {
        drop(guard);
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    drop(guard);

    let path_wide = wide_path(path);
    // SAFETY: both names are NUL-terminated; MOVEFILE_WRITE_THROUGH makes the
    // rename durable before install.json is written.
    let moved = unsafe {
        MoveFileExW(
            temporary_wide.as_ptr(),
            path_wide.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        // SAFETY: GetLastError takes no arguments.
        let code = unsafe { GetLastError() };
        let _ = std::fs::remove_file(&temporary);
        return Err(io_error(format!(
            "MoveFileExW failed for {} with Win32 error {code}",
            path.display()
        )));
    }
    Ok(())
}

/// Windows installer host: SCM backend plus ACL, owner.sid and Event Log
/// helpers.
pub struct WindowsInstallerHost {
    scm: WindowsScm,
}

impl WindowsInstallerHost {
    /// Creates the host and verifies that the local SCM is reachable.
    ///
    /// # Errors
    ///
    /// Forwards [WindowsScm::new].
    pub fn new() -> Result<Self, ServiceControlError> {
        Ok(Self {
            scm: WindowsScm::new()?,
        })
    }

    /// Creates the host around an existing SCM backend.
    #[must_use]
    pub const fn with_scm(scm: WindowsScm) -> Self {
        Self { scm }
    }
}

impl crate::installer::InstallerHost for WindowsInstallerHost {
    fn scm(&self) -> &dyn Scm {
        &self.scm
    }

    fn current_user_sid(&self) -> Result<String, ServiceControlError> {
        crate::ipc_server::current_user_sid()
            .map_err(|error| io_error(format!("the interactive user SID is unavailable: {error}")))
    }

    fn prepare_install_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        create_secured_directory(path, INSTALL_ROOT_SDDL)
    }

    fn prepare_data_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        create_secured_directory(path, DATA_ROOT_SDDL)
    }

    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError> {
        write_owner_sid_file(path, sid)
    }

    fn register_event_log(&self) -> Result<(), ServiceControlError> {
        register_event_log_source(&event_log_message_file())
    }

    fn unregister_event_log(&self) -> Result<(), ServiceControlError> {
        unregister_event_log_source(&event_log_message_file())
    }
}

fn event_log_message_file() -> PathBuf {
    let program_files = std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    program_files.join(PRODUCT_NAME).join(SERVICE_BINARY_FILE)
}

fn register_event_log_source(binary: &Path) -> Result<(), ServiceControlError> {
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    let mut key: HKEY = null_mut();
    // SAFETY: the subkey is NUL-terminated and the key handle is closed below.
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if opened == ERROR_SUCCESS {
        // SAFETY: the handle was opened above.
        unsafe {
            RegCloseKey(key);
        }
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} already exists; refusing to overwrite a foreign Event Log source"
        )));
    }
    if opened != ERROR_FILE_NOT_FOUND {
        return Err(registry_error("RegOpenKeyExW", opened));
    }

    let mut disposition = 0u32;
    // SAFETY: the subkey is NUL-terminated, no class and no security
    // attributes are needed for a fixed machine key.
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut key,
            &mut disposition,
        )
    };
    if created != ERROR_SUCCESS {
        return Err(registry_error("RegCreateKeyExW", created));
    }
    let guard = KeyGuard(key);

    let result = set_registry_string(key, EVENT_MESSAGE_FILE_VALUE, &binary.to_string_lossy())
        .and_then(|()| set_registry_dword(key, TYPES_SUPPORTED_VALUE, EVENT_LOG_TYPES));
    if let Err(error) = result {
        drop(guard);
        let _ = delete_event_log_key();
        return Err(error);
    }
    Ok(())
}

fn unregister_event_log_source(binary: &Path) -> Result<(), ServiceControlError> {
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    let mut key: HKEY = null_mut();
    // SAFETY: the subkey is NUL-terminated and the key handle is closed below.
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if opened == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if opened != ERROR_SUCCESS {
        return Err(registry_error("RegOpenKeyExW", opened));
    }
    let guard = KeyGuard(key);
    let registered = registry_string(key, EVENT_MESSAGE_FILE_VALUE);
    drop(guard);

    let registered = registered?;
    if !registered.eq_ignore_ascii_case(&binary.to_string_lossy()) {
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} belongs to another product; refusing to delete it"
        )));
    }
    delete_event_log_key()
}

fn delete_event_log_key() -> Result<(), ServiceControlError> {
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    // SAFETY: the subkey is NUL-terminated; the key is deleted from HKLM.
    let deleted =
        unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), KEY_WOW64_64KEY, 0) };
    match deleted {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        other => Err(registry_error("RegDeleteKeyExW", other)),
    }
}

fn set_registry_string(hkey: HKEY, name: &str, value: &str) -> Result<(), ServiceControlError> {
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

fn set_registry_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), ServiceControlError> {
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

fn registry_string(hkey: HKEY, name: &str) -> Result<String, ServiceControlError> {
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
    if value_type != REG_SZ || size == 0 {
        return Err(io_error(format!(
            "{EVENT_MESSAGE_FILE_VALUE} is not a REG_SZ value"
        )));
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

fn write_bytes(handle: HANDLE, bytes: &[u8]) -> Result<(), ServiceControlError> {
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

fn flush(handle: HANDLE) -> Result<(), ServiceControlError> {
    // SAFETY: the handle is open for writing.
    if unsafe { FlushFileBuffers(handle) } == 0 {
        return Err(io_error("FlushFileBuffers failed for owner.sid"));
    }
    Ok(())
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn sid_to_string(sid: PSID) -> Result<String, ServiceControlError> {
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

fn io_error(message: impl Into<String>) -> ServiceControlError {
    ServiceControlError::Io(message.into())
}

fn win32_error(operation: &str, path: &Path) -> ServiceControlError {
    // SAFETY: GetLastError takes no arguments.
    let code = unsafe { GetLastError() };
    io_error(format!(
        "{operation} failed for {} with Win32 error {code}",
        path.display()
    ))
}

fn registry_error(operation: &str, code: WIN32_ERROR) -> ServiceControlError {
    io_error(format!("{operation} failed with Win32 error {code}"))
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, ServiceControlError> {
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

struct OwnedDescriptor(PSECURITY_DESCRIPTOR);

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

struct FileGuard(HANDLE);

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

struct KeyGuard(HKEY);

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
