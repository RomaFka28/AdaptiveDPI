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
//! Registration accepts only a newly created key and stores a per-install
//! marker next to `EventMessageFile`. An existing key is never modified, and
//! unregister removes the source only when both the marker and the message file
//! belong to the install passed by the caller.

use std::ffi::c_void;
use std::fs::File as StdFile;
use std::io::Read;
use std::mem::size_of;
use std::ops::Deref;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

// The WinDivert payload names are part of the cross-platform install contract;
// they are defined in [crate::installer] and re-exported here so every existing
// `installer_windows::WINDIVERT_*` path keeps working.
pub use crate::installer::{
    windivert_data_root_file_names, windivert_install_root_file_names,
    WINDIVERT_DATA_ROOT_FILE_NAMES, WINDIVERT_DLL_FILE, WINDIVERT_INSTALL_ROOT_FILE_NAMES,
    WINDIVERT_LICENSE_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_RECORD_FILE,
    WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SYS_FILE,
};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER,
    ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS,
    GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP, MB_ERR_INVALID_CHARS};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptGetProperty, BCryptHash, BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE,
    BCRYPT_HASH_HANDLE, BCRYPT_OBJECT_LENGTH, BCRYPT_SHA256_ALGORITHM,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl, SetFileSecurityW,
    ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileDispositionInfo, FlushFileBuffers, GetDriveTypeW,
    GetFileInformationByHandle, MoveFileExW, ReadFile, SetFileInformationByHandle, WriteFile,
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING,
    READ_CONTROL,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
    REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN,
};

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;

use crate::installer::{
    valid_install_id, validated_owner_sid, CONFIG_FILES, INSTALL_RECORD_FILE, OWNER_SID_FILE,
    SERVICE_BINARY_FILE, WINDIVERT_DRIVER_SERVICE_NAME,
};
use crate::owner_file::{read_owner_sid, OwnerFilePolicy};
use crate::service_manager::{Scm, ServiceControlError, ServiceState, SERVICE_WAIT_TIMEOUT};
use crate::service_manager_windows::{
    map_scm_error, map_service_state, ServiceManagerAccess, WindowsScm,
};

pub use crate::owner_file::MAX_OWNER_SID_BYTES;
pub use windows_sys::Win32::System::Registry::{REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY};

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

/// Data root DACL used by the elevated installer: the same restricted write
/// policy with Administrators as the explicit owner so an empty crashed root
/// can be safely pruned.
pub const DATA_ROOT_SDDL_TRUSTED: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// Full Event Log source key.
pub const EVENT_LOG_SOURCE_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

/// Event Log source key relative to HKLM.
pub const EVENT_LOG_SOURCE_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

/// Value name that carries the per-install Event Log ownership marker.
pub const EVENT_LOG_MARKER_VALUE: &str = "AdpiInstallId";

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
    /// Raw ACE flags, including INHERIT_ONLY_ACE.
    pub flags: u8,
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
    parse_path_security(owner, dacl, descriptor, &path.display().to_string())
}

fn read_handle_security(handle: HANDLE, label: &str) -> Result<PathSecurity, ServiceControlError> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open for READ_CONTROL; the descriptor is released
    // by the guard below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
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
            "GetSecurityInfo failed for {label} with Win32 error {status}"
        )));
    }
    let _descriptor = OwnedDescriptor(descriptor);
    parse_path_security(owner, dacl, descriptor, label)
}

fn parse_path_security(
    owner: PSID,
    dacl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
    label: &str,
) -> Result<PathSecurity, ServiceControlError> {
    if owner.is_null() || dacl.is_null() {
        return Err(io_error(format!("{label} has no owner or no DACL")));
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: the descriptor is valid until the guard drops.
    let controlled =
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    if controlled == 0 {
        return Err(io_error(format!(
            "GetSecurityDescriptorControl failed for {label}"
        )));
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
        return Err(io_error(format!("GetAclInformation failed for {label}")));
    }

    let mut aces = Vec::with_capacity(info.AceCount as usize);
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: index is within AceCount and the DACL outlives the loop.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(io_error(format!("GetAce failed for {label}")));
        }
        // SAFETY: the ACE header is shared by every ACE type; mask and SID are
        // read only for plain allow-ACEs.
        let ace = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
        if u32::from(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Err(io_error(format!(
                "{label} contains ACE type {} which is not modelled",
                ace.Header.AceType
            )));
        }
        let sid = std::ptr::addr_of!(ace.SidStart).cast::<c_void>() as PSID;
        aces.push(PathAce {
            sid: sid_to_string(sid)?,
            mask: ace.Mask,
            flags: ace.Header.AceFlags,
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

    // The file is only usable when the service can read it back under the
    // default owner policy. A mismatch or read error removes the file, so the
    // install fails closed instead of leaving an untrusted owner.sid behind.
    verify_owner_sid_file(path, &sid)
}

/// Verifies a written `owner.sid` through the default owner policy.
///
/// The expected value must match exactly. Any read error or mismatch removes
/// the file and returns an error, because the service would refuse to start
/// with an owner.sid it cannot trust.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the file cannot be read back or its
/// value differs from `expected`.
pub fn verify_owner_sid_file(path: &Path, expected: &str) -> Result<(), ServiceControlError> {
    match read_owner_sid(path, &OwnerFilePolicy::default()) {
        Ok(actual) if actual == expected => Ok(()),
        Ok(actual) => {
            let _ = std::fs::remove_file(path);
            Err(io_error(format!(
                "owner.sid read-back returned {actual:?}, expected {expected:?}; the file was removed"
            )))
        }
        Err(error) => {
            let _ = std::fs::remove_file(path);
            Err(io_error(format!(
                "owner.sid cannot be verified after writing: {error}; the file was removed"
            )))
        }
    }
}

/// Optional WinDivert package staged into the same install root as the
/// service.
#[derive(Clone, Debug)]
pub struct WindowsWindivertConfig {
    /// Caller-supplied local .zip archive.
    pub package: PathBuf,
    /// Task 8 verifier script that performs archive, file and signature checks.
    pub verifier_script: PathBuf,
    /// Administrator-protected root that must contain the verifier script.
    pub verifier_root: PathBuf,
}

/// Windows installer host: SCM backend plus ACL, owner.sid and Event Log
/// helpers.
pub struct WindowsInstallerHost {
    scm: WindowsScm,
    windivert: Option<WindowsWindivertConfig>,
    prepared: Mutex<Option<VerifiedWindivertPackage>>,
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
            windivert: None,
            prepared: Mutex::new(None),
        })
    }

    /// Creates the host around an existing SCM backend.
    #[must_use]
    pub const fn with_scm(scm: WindowsScm) -> Self {
        Self {
            scm,
            windivert: None,
            prepared: Mutex::new(None),
        }
    }

    /// Installs the pinned WinDivert package after the control plane.
    ///
    /// The package is verified before any file is written. Without this
    /// option an install behaves exactly as before and leaves WinDivert
    /// untouched.
    #[must_use]
    pub fn with_windivert(
        mut self,
        package: PathBuf,
        verifier_script: PathBuf,
        verifier_root: PathBuf,
    ) -> Self {
        self.windivert = Some(WindowsWindivertConfig {
            package,
            verifier_script,
            verifier_root,
        });
        self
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
        create_secured_directory(path, DATA_ROOT_SDDL_TRUSTED)
    }

    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError> {
        write_owner_sid_file(path, sid)
    }

    fn register_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        register_event_log_source(install_root, install_id)
    }

    fn unregister_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        unregister_event_log_source(install_root, install_id)
    }

    fn detach_windivert_driver(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        // A reparse point cannot prove which file the driver maps, so the
        // driver is left alone. A missing file is different: the service may
        // still be registered to this install's path after a partial attempt,
        // and the path comparison below is the ownership proof.
        let sys = install_root.join(WINDIVERT_SYS_FILE);
        match std::fs::symlink_metadata(&sys) {
            Ok(metadata)
                if !metadata.is_file()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
            {
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Ok(()),
        }
        crate::installer::detach_owned_windivert_driver(
            &WindowsWindivertDriver,
            install_root,
            |name| std::env::var(name).ok(),
            SERVICE_WAIT_TIMEOUT,
        )
    }

    fn prepare_windivert(&self, staging_parent: &Path) -> Result<(), ServiceControlError> {
        let Some(config) = &self.windivert else {
            return Ok(());
        };
        validate_local_filesystem_path(&config.package, "the WinDivert package")?;
        validate_local_filesystem_path(&config.verifier_script, "the WinDivert verifier script")?;
        validate_local_filesystem_path(
            &config.verifier_root,
            "the WinDivert verifier protected root",
        )?;
        let anchor = pinned_windivert_trust_anchor()?;
        let staging = create_protected_staging_directory(staging_parent)?;
        let verifier = match ScriptWindivertVerifier::new_prepared_staging(
            config.verifier_script.clone(),
            config.verifier_root.clone(),
        ) {
            Ok(verifier) => verifier,
            Err(error) => {
                let expected = Some(staging.identity());
                let (path, lock, _identity) = staging.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
                return Err(error);
            }
        };
        let verified = verifier.verify_in_staging(&config.package, &anchor, staging)?;
        *self.prepared.lock().expect("prepared package lock") = Some(verified);
        Ok(())
    }

    fn install_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<(), ServiceControlError> {
        let Some(config) = &self.windivert else {
            return Ok(());
        };
        let Some(verified) = self.prepared.lock().expect("prepared package lock").take() else {
            return Err(io_error(
                "the WinDivert package was not verified before final installation",
            ));
        };
        let anchor = pinned_windivert_trust_anchor()?;
        let verifier = ScriptWindivertVerifier::new(
            config.verifier_script.clone(),
            config.verifier_root.clone(),
            data_root.to_path_buf(),
        )?;
        WindivertInstaller::new(&verifier, &LoaderWindivertSelfTest, anchor).install_verified(
            &WindivertInstallOptions {
                package: config.package.clone(),
                install_root: install_root.to_path_buf(),
                data_root: data_root.to_path_buf(),
            },
            verified,
        )?;
        Ok(())
    }

    fn reap_stale_staging(
        &self,
        data_root: &Path,
        staging_parent: &Path,
    ) -> Result<(), ServiceControlError> {
        reap_stale_staging_roots(data_root, staging_parent)
    }

    fn preflight_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<crate::installer::WindivertRemoval, ServiceControlError> {
        let plan = plan_windivert_uninstall_for_production(install_root, data_root)?;
        Ok(crate::installer::WindivertRemoval {
            removed: Vec::new(),
            preserved: plan.preserved,
        })
    }

    fn uninstall_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<crate::installer::WindivertRemoval, ServiceControlError> {
        let report = uninstall_windivert(install_root, data_root)?;
        Ok(crate::installer::WindivertRemoval {
            removed: report.removed,
            preserved: report.preserved,
        })
    }

    fn install_root_extra_entries(&self) -> &'static [&'static str] {
        windivert_install_root_file_names()
    }

    fn data_root_extra_entries(&self) -> &'static [&'static str] {
        windivert_data_root_file_names()
    }
}

/// Registry value of the WinDivert driver service that names its SYS file.
const WINDIVERT_IMAGE_PATH_VALUE: &str = "ImagePath";

/// SCM and registry backend of [crate::installer::WindivertDriver].
struct WindowsWindivertDriver;

impl crate::installer::WindivertDriver for WindowsWindivertDriver {
    fn image_path(&self) -> Result<Option<String>, ServiceControlError> {
        read_windivert_image_path()
    }

    fn query(&self) -> Result<ServiceState, ServiceControlError> {
        let status = windivert_driver_service(ServiceAccess::QUERY_STATUS)?
            .query_status()
            .map_err(map_scm_error)?;
        Ok(map_service_state(status.current_state))
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        windivert_driver_service(ServiceAccess::STOP)?
            .stop()
            .map(|_status| ())
            .map_err(map_scm_error)
    }

    fn delete(&self) -> Result<(), ServiceControlError> {
        windivert_driver_service(ServiceAccess::DELETE)?
            .delete()
            .map_err(map_scm_error)
    }
}

/// Opens the WinDivert driver service with just the rights one operation
/// needs.
fn windivert_driver_service(access: ServiceAccess) -> Result<Service, ServiceControlError> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(map_scm_error)?
        .open_service(WINDIVERT_DRIVER_SERVICE_NAME, access)
        .map_err(map_scm_error)
}

/// Reads the driver service `ImagePath` without changing anything.
///
/// A missing key, a missing value, a value of another type and any access
/// failure are reported as `None`: an unreadable value must never authorize
/// stopping or deleting the driver. REG_SZ and REG_EXPAND_SZ are accepted;
/// the caller expands `%NAME%` variables before comparing the path.
fn read_windivert_image_path() -> Result<Option<String>, ServiceControlError> {
    let subkey = wide_str(&format!(
        r"SYSTEM\CurrentControlSet\Services\{WINDIVERT_DRIVER_SERVICE_NAME}"
    ));
    let mut key: HKEY = null_mut();
    // SAFETY: the subkey is NUL-terminated, no class and no security
    // attributes are needed for a fixed machine key, and the handle is closed
    // by the guard below.
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if opened != ERROR_SUCCESS {
        return Ok(None);
    }
    let guard = KeyGuard(key);
    let value = registry_string_of_type(key, WINDIVERT_IMAGE_PATH_VALUE, true);
    drop(guard);
    Ok(value.ok())
}

/// Accepts a new source or an existing source that already is this install.
///
/// `RegCreateKeyExW` reports either a newly created key or an existing one.
/// A leftover key from a previous install of the same root is adopted: its
/// `EventMessageFile` still names this install's service binary, and refusing
/// it would make a reinstall impossible after an interrupted uninstall. Any
/// other existing source is foreign and is never modified.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for an existing foreign source, a missing
/// message file on an existing key, or an unexpected disposition.
pub fn require_usable_event_log_key(
    disposition: u32,
    registered_message_file: Option<&str>,
    expected_binary: &Path,
) -> Result<(), ServiceControlError> {
    if disposition == REG_CREATED_NEW_KEY {
        return Ok(());
    }
    if disposition == REG_OPENED_EXISTING_KEY {
        let ours = registered_message_file.is_some_and(|registered| {
            registered.eq_ignore_ascii_case(&expected_binary.to_string_lossy())
        });
        if ours {
            return Ok(());
        }
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} already exists; refusing to modify an existing Event Log source"
        )));
    }
    Err(io_error(format!(
        "RegCreateKeyExW returned unexpected disposition {disposition}"
    )))
}

/// Returns Ok only when a registered Event Log source belongs to this install.
///
/// The message file is the ownership proof: it must be `install_root` joined
/// with the service binary name. The marker must be present, but a stale
/// marker from an earlier install of the same root is still ours — refusing it
/// would leave a source behind that blocks every later install. A different
/// message file is a foreign source and is never deleted.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the source has no marker, the
/// expected id is empty, or the message file belongs to another install.
pub fn event_log_source_matches(
    registered_message_file: &str,
    registered_marker: &str,
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
    if install_id.is_empty() || registered_marker.is_empty() {
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} carries no install marker; refusing to delete it"
        )));
    }
    let expected = install_root.join(SERVICE_BINARY_FILE);
    if !registered_message_file.eq_ignore_ascii_case(&expected.to_string_lossy()) {
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} points at {registered_message_file:?}, not this install's service binary; refusing to delete it"
        )));
    }
    Ok(())
}

fn register_event_log_source(
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
    if !valid_install_id(install_id) {
        return Err(io_error(format!(
            "install id {install_id:?} is not a valid Event Log marker"
        )));
    }
    let binary = install_root.join(SERVICE_BINARY_FILE);
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    let mut key: HKEY = null_mut();
    let mut disposition = 0u32;
    // SAFETY: the subkey is NUL-terminated, no class and no security
    // attributes are needed for a fixed machine key, and the handle is closed
    // by the guard below.
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            // Adopting a leftover source needs to read its message file, so
            // the create handle must carry KEY_QUERY_VALUE as well.
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut key,
            &mut disposition,
        )
    };
    if created != ERROR_SUCCESS {
        return Err(registry_error("RegCreateKeyExW", created));
    }
    let guard = KeyGuard(key);
    // An existing key is adopted only when it already points at this
    // install's binary; a foreign source is refused before any write.
    let existing_message = if disposition == REG_OPENED_EXISTING_KEY {
        Some(registry_string(key, EVENT_MESSAGE_FILE_VALUE)?)
    } else {
        None
    };
    require_usable_event_log_key(disposition, existing_message.as_deref(), &binary)?;
    let created_new = disposition == REG_CREATED_NEW_KEY;

    // The marker goes first: a partial registration is then still provably
    // owned by this install and rollback can delete it.
    let result = set_registry_string(key, EVENT_LOG_MARKER_VALUE, install_id)
        .and_then(|()| {
            set_registry_string(key, EVENT_MESSAGE_FILE_VALUE, &binary.to_string_lossy())
        })
        .and_then(|()| set_registry_dword(key, TYPES_SUPPORTED_VALUE, EVENT_LOG_TYPES));
    if let Err(error) = result {
        drop(guard);
        // Only a key this call created may be rolled back; an adopted source
        // stays, and the next uninstall still recognises it by its message
        // file.
        if created_new {
            let _ = delete_event_log_key();
        }
        return Err(error);
    }
    Ok(())
}

fn unregister_event_log_source(
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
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
    let registered_message_file = registry_string(key, EVENT_MESSAGE_FILE_VALUE);
    let registered_marker = registry_string(key, EVENT_LOG_MARKER_VALUE);
    drop(guard);

    event_log_source_matches(
        &registered_message_file?,
        &registered_marker?,
        install_root,
        install_id,
    )?;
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
    registry_string_of_type(hkey, name, false)
}

/// Reads a REG_SZ value, optionally also accepting REG_EXPAND_SZ.
fn registry_string_of_type(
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

fn record_error(message: impl Into<String>) -> ServiceControlError {
    ServiceControlError::InstallRecord(message.into())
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

// ---------------------------------------------------------------------------
// WinDivert package installation
// ---------------------------------------------------------------------------

/// Pinned trust anchor embedded at build time from the Task 8 contract.
///
/// The bytes are the repository document; a release build cannot substitute a
/// different anchor at run time.
pub const WINDIVERT_TRUST_ANCHOR_JSON: &str =
    include_str!("../../../installer/windivert-trust.json");

/// Authored notice staged into the install root and copied by the installer.
///
/// The official archive does not contain this file, so it is committed here
/// and embedded in the binary.
pub const WINDIVERT_NOTICE_TEXT: &str = include_str!("../../../installer/WinDivert-NOTICE.txt");

/// Authored LGPL written offer staged into the install root.
pub const WINDIVERT_SOURCE_OFFER_TEXT: &str =
    include_str!("../../../installer/WinDivert-SOURCE-OFFER.txt");

/// Schema version understood by [read_windivert_record].
pub const WINDIVERT_RECORD_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of the WinDivert install record.
pub const WINDIVERT_RECORD_MAX_BYTES: u64 = 16 * 1024;

/// Pinned x64 part of the WinDivert trust anchor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WindivertX64Anchor {
    /// Pinned DLL file name.
    pub dll_name: String,
    /// Pinned DLL size in bytes.
    pub dll_size: u64,
    /// Pinned DLL SHA-256, lowercase or uppercase hex.
    pub dll_sha256: String,
    /// Expected DLL Authenticode state: NotSigned or Valid.
    pub dll_authenticode: String,
    /// Pinned SYS file name.
    pub sys_name: String,
    /// Pinned SYS size in bytes.
    pub sys_size: u64,
    /// Pinned SYS SHA-256, lowercase or uppercase hex.
    pub sys_sha256: String,
    /// Expected SYS Authenticode state; installs require Valid.
    pub sys_authenticode: String,
    /// Expected SYS file version, major.minor.
    pub sys_file_version: String,
    /// Informational publisher subject; never used as the trust decision.
    #[serde(default)]
    pub publisher_subject: Option<String>,
    /// Publisher certificate thumbprint that signed the SYS.
    pub publisher_thumbprint: String,
    /// Additional official binary names allowed in a package but never
    /// copied, such as the x86 companion driver.
    #[serde(default)]
    pub allowed_extra_binary_names: Vec<String>,
}

/// Task 8 trust anchor for the official WinDivert package.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WindivertTrustAnchor {
    /// Anchor schema version; only 1 is accepted.
    pub schema_version: u32,
    /// Product name; only WinDivert is accepted.
    pub product: String,
    /// Official package version, major.minor.patch.
    pub version: String,
    /// Official HTTPS download URL.
    pub package_url: String,
    /// Pinned archive size in bytes.
    pub package_size: u64,
    /// Pinned archive SHA-256.
    pub package_sha256: String,
    /// x64 file pins.
    pub x64: WindivertX64Anchor,
    /// LGPL licence file name.
    pub license_file: String,
    /// Pinned LGPL licence size in bytes.
    pub license_size: u64,
    /// Pinned LGPL licence SHA-256.
    pub license_sha256: String,
    /// LGPL written-offer file name.
    pub source_offer_file: String,
    /// Upstream notice file name.
    pub notice_file: String,
    /// Free-form notes from the anchor document.
    #[serde(default)]
    pub notes: Option<String>,
}

/// Parses and validates an embedded or caller-supplied trust anchor.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the JSON is malformed or any pinned
/// value is missing, out of range or internally inconsistent.
pub fn parse_windivert_trust_anchor(
    json: &str,
) -> Result<WindivertTrustAnchor, ServiceControlError> {
    let anchor: WindivertTrustAnchor = serde_json::from_str(json).map_err(|error| {
        io_error(format!(
            "the WinDivert trust anchor is not valid JSON: {error}"
        ))
    })?;
    validate_windivert_anchor(&anchor)?;
    Ok(anchor)
}

/// Parses the pinned repository trust anchor.
///
/// # Errors
///
/// Forwards [parse_windivert_trust_anchor].
pub fn pinned_windivert_trust_anchor() -> Result<WindivertTrustAnchor, ServiceControlError> {
    parse_windivert_trust_anchor(WINDIVERT_TRUST_ANCHOR_JSON)
}

fn validate_windivert_anchor(anchor: &WindivertTrustAnchor) -> Result<(), ServiceControlError> {
    if anchor.schema_version != 1 {
        return Err(io_error(
            "the WinDivert trust anchor schema_version must be 1",
        ));
    }
    if anchor.product != "WinDivert" {
        return Err(io_error(
            "the WinDivert trust anchor product must be WinDivert",
        ));
    }
    if !valid_version(&anchor.version, 3) {
        return Err(io_error(
            "the WinDivert trust anchor version must be major.minor.patch",
        ));
    }
    if !anchor.package_url.starts_with("https://") {
        return Err(io_error(
            "the WinDivert trust anchor package_url must use https",
        ));
    }
    if anchor.package_size == 0 || !is_sha256_hex(&anchor.package_sha256) {
        return Err(io_error(
            "the WinDivert trust anchor archive size or SHA-256 is invalid",
        ));
    }

    let x64 = &anchor.x64;
    for (name, label) in [
        (&x64.dll_name, "dll_name"),
        (&x64.sys_name, "sys_name"),
        (&anchor.license_file, "license_file"),
        (&anchor.notice_file, "notice_file"),
        (&anchor.source_offer_file, "source_offer_file"),
    ] {
        if !is_flat_name(name) {
            return Err(io_error(format!(
                "the WinDivert trust anchor {label} must be a flat file name"
            )));
        }
    }
    if x64.dll_name.eq_ignore_ascii_case(&x64.sys_name) {
        return Err(io_error(
            "the WinDivert trust anchor DLL and SYS names must differ",
        ));
    }
    if x64.dll_size == 0
        || x64.sys_size == 0
        || !is_sha256_hex(&x64.dll_sha256)
        || !is_sha256_hex(&x64.sys_sha256)
    {
        return Err(io_error(
            "the WinDivert trust anchor file size or SHA-256 is invalid",
        ));
    }
    if !matches!(x64.dll_authenticode.as_str(), "NotSigned" | "Valid") {
        return Err(io_error(
            "the WinDivert trust anchor dll_authenticode must be NotSigned or Valid",
        ));
    }
    if x64.sys_authenticode != "Valid" {
        return Err(io_error(
            "the WinDivert trust anchor sys_authenticode must be Valid",
        ));
    }
    if !valid_version(&x64.sys_file_version, 2) {
        return Err(io_error(
            "the WinDivert trust anchor sys_file_version must be major.minor",
        ));
    }
    let package_prefix = anchor
        .version
        .rsplit_once('.')
        .map_or("", |(prefix, _)| prefix);
    if package_prefix != x64.sys_file_version {
        return Err(io_error(format!(
            "the WinDivert trust anchor version {} does not match sys_file_version {}",
            anchor.version, x64.sys_file_version
        )));
    }
    if !is_thumbprint_hex(&x64.publisher_thumbprint) {
        return Err(io_error(
            "the WinDivert trust anchor publisher_thumbprint must be 40 hex characters",
        ));
    }
    if anchor.license_size == 0 || !is_sha256_hex(&anchor.license_sha256) {
        return Err(io_error(
            "the WinDivert trust anchor license size or SHA-256 is invalid",
        ));
    }

    let mut extras: Vec<String> = Vec::new();
    for name in &x64.allowed_extra_binary_names {
        if !is_flat_name(name) {
            return Err(io_error(
                "the WinDivert trust anchor allowed_extra_binary_names must be flat file names",
            ));
        }
        if extras.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
            return Err(io_error(format!(
                "the WinDivert trust anchor repeats the extra binary {name:?}"
            )));
        }
        extras.push(name.clone());
    }

    let documents = [
        &anchor.license_file,
        &anchor.notice_file,
        &anchor.source_offer_file,
    ];
    for (index, name) in documents.iter().enumerate() {
        if documents
            .iter()
            .skip(index + 1)
            .any(|other| other.eq_ignore_ascii_case(name))
        {
            return Err(io_error(
                "the WinDivert trust anchor document names must be distinct",
            ));
        }
    }
    Ok(())
}

fn valid_version(value: &str, parts: usize) -> bool {
    let pieces: Vec<&str> = value.split('.').collect();
    pieces.len() == parts
        && pieces
            .iter()
            .all(|piece| !piece.is_empty() && piece.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_thumbprint_hex(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_flat_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':'])
        && !name.bytes().any(|byte| byte < 0x20)
}

/// Package form accepted by the installer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindivertPackageKind {
    /// A caller-supplied .zip archive whose SHA-256 and size are pinned.
    Zip,
    /// An already extracted directory; the archive digest is unavailable, so
    /// every pinned file hash and the SYS signature must still match.
    Directory,
}

impl WindivertPackageKind {
    /// Stable record name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Directory => "directory",
        }
    }
}

/// One package file whose bytes were verified before installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWindivertFile {
    /// Flat file name inside the install root.
    pub name: String,
    /// Verified source path.
    pub path: PathBuf,
    /// Lowercase SHA-256 of the source bytes.
    pub sha256: String,
    /// Source size in bytes.
    pub size: u64,
}

impl VerifiedWindivertFile {
    /// Builds a verified file description.
    #[must_use]
    pub fn new(name: String, path: PathBuf, sha256: String, size: u64) -> Self {
        Self {
            name,
            path,
            sha256,
            size,
        }
    }
}

/// Package shape returned only after the verifier accepted it.
#[derive(Debug)]
pub struct VerifiedWindivertPackage {
    /// Archive or directory form.
    pub kind: WindivertPackageKind,
    /// Verified archive SHA-256; None for an extracted directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for an extracted directory.
    pub package_size: Option<u64>,
    /// Root directory that contains [Self::files].
    pub root: PathBuf,
    /// Exactly the five package files later copied into the install root.
    pub files: Vec<VerifiedWindivertFile>,
    /// Publisher thumbprint observed by the signature verifier.
    pub publisher_thumbprint: String,
    /// Directory that holds the authored notice and source offer.
    pub documents_root: PathBuf,
    /// Warnings reported by the verifier, decoded from console output.
    warnings: Vec<String>,
    staging: Option<PathBuf>,
    /// Directory identity captured when verification took ownership.
    staging_identity: Option<StageIdentity>,
    /// Held until drop so a concurrent reaper never treats this stage as stale.
    staging_guard: Option<ProtectedStaging>,
}

impl VerifiedWindivertPackage {
    /// Builds a package description for an injected verifier.
    ///
    /// The installer still rechecks the shape, names, sizes and hashes, so a
    /// test double cannot bypass the local checks by lying here.
    #[must_use]
    pub fn new(
        kind: WindivertPackageKind,
        package_sha256: Option<String>,
        package_size: Option<u64>,
        root: PathBuf,
        files: Vec<VerifiedWindivertFile>,
        publisher_thumbprint: String,
    ) -> Self {
        Self {
            kind,
            package_sha256,
            package_size,
            documents_root: root.clone(),
            root,
            files,
            publisher_thumbprint,
            warnings: Vec::new(),
            staging: None,
            staging_identity: None,
            staging_guard: None,
        }
    }

    /// Points notice and source-offer files at a separate staging root.
    ///
    /// Production verification stages the authored documents outside the
    /// package root, exactly like the verifier install-root input.
    #[must_use]
    pub fn with_documents_root(mut self, documents_root: PathBuf) -> Self {
        self.documents_root = documents_root;
        self
    }

    /// Returns warnings reported by the verifier.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    fn with_staging_opt(mut self, staging: Option<PathBuf>) -> Self {
        self.staging = staging;
        self
    }

    fn with_staging_guard(
        mut self,
        staging_guard: Option<ProtectedStaging>,
        staging_identity: Option<StageIdentity>,
    ) -> Self {
        self.staging_guard = staging_guard;
        self.staging_identity = staging_identity;
        self
    }
}

impl Drop for VerifiedWindivertPackage {
    fn drop(&mut self) {
        if let Some(staging) = self.staging.take() {
            let guard = self.staging_guard.take();
            let expected = guard
                .as_ref()
                .map(ProtectedStaging::identity)
                .or(self.staging_identity);
            let lock = guard.map(|guard| {
                let (_path, lock, _identity) = guard.into_parts();
                lock
            });
            // One cleanup path holds the root handle through deletion and
            // validates the object identity before removing anything.
            let _ = cleanup_staging(&staging, lock, expected);
        }
    }
}

/// Verifies a caller-supplied package against the pinned trust anchor.
///
/// Implementations must not write into the install root. A production
/// implementation may unpack into a private staging directory, which the
/// returned value removes on drop.
pub trait WindivertPackageVerifier {
    /// Returns the verified package or a fatal error.
    ///
    /// # Errors
    ///
    /// Any hash, size, signature, publisher, document or package-shape
    /// mismatch is fatal.
    fn verify(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError>;
}

/// Fixed system PowerShell and the directories it runs under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemPowerShell {
    /// Absolute System32\WindowsPowerShell\v1.0\powershell.exe.
    pub powershell: PathBuf,
    /// Absolute Windows directory from GetWindowsDirectoryW.
    pub windows_directory: PathBuf,
    /// Absolute System32 directory from GetSystemDirectoryW.
    pub system_directory: PathBuf,
}

/// Resolves the fixed system PowerShell executable.
///
/// PATH and the process SystemRoot are not consulted: the directories come
/// from GetSystemDirectoryW and GetWindowsDirectoryW.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the system APIs fail or the fixed
/// executable is not a regular file below System32.
pub fn system_powershell() -> Result<SystemPowerShell, ServiceControlError> {
    let system_directory = read_system_path(true)?;
    let windows_directory = read_system_path(false)?;
    let powershell = resolve_system_powershell(&system_directory, &windows_directory)?;
    Ok(SystemPowerShell {
        powershell,
        windows_directory,
        system_directory,
    })
}

/// Returns only the fixed PowerShell path.
///
/// # Errors
///
/// Forwards [system_powershell].
pub fn system_powershell_path() -> Result<PathBuf, ServiceControlError> {
    Ok(system_powershell()?.powershell)
}

/// Resolves PowerShell from injected system directories.
///
/// The helper is pure apart from the final file check so relative, UNC and
/// out-of-tree roots can be rejected without touching the environment.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a relative or UNC directory, a
/// System32 outside the Windows directory, or a missing/non-regular
/// powershell.exe.
pub fn resolve_system_powershell(
    system_directory: &Path,
    windows_directory: &Path,
) -> Result<PathBuf, ServiceControlError> {
    if !system_directory.is_absolute() || !windows_directory.is_absolute() {
        return Err(io_error(
            "the system and Windows directories must be absolute paths",
        ));
    }
    if has_unc_prefix(system_directory) || has_unc_prefix(windows_directory) {
        return Err(io_error(
            "UNC system and Windows directories are not accepted",
        ));
    }
    if !system_directory.starts_with(windows_directory) || system_directory == windows_directory {
        return Err(io_error(
            "the system directory must be a child of the Windows directory",
        ));
    }
    let candidate = system_directory
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    require_regular_file_path(&candidate, "the system PowerShell")?;
    let canonical_windows = std::fs::canonicalize(windows_directory).map_err(|error| {
        io_error(format!(
            "the Windows directory {} cannot be resolved: {error}",
            windows_directory.display()
        ))
    })?;
    let canonical_system = std::fs::canonicalize(system_directory).map_err(|error| {
        io_error(format!(
            "the system directory {} cannot be resolved: {error}",
            system_directory.display()
        ))
    })?;
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| {
        io_error(format!(
            "the system PowerShell {} cannot be resolved: {error}",
            candidate.display()
        ))
    })?;
    if !canonical_system.starts_with(&canonical_windows)
        || !canonical.starts_with(&canonical_system)
    {
        return Err(io_error(
            "the system PowerShell resolves outside the resolved system directory",
        ));
    }
    Ok(canonical)
}

fn read_system_path(system32: bool) -> Result<PathBuf, ServiceControlError> {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the buffer is valid for its full length and the API writes at
    // most that many UTF-16 units, including the terminating NUL.
    let length = unsafe {
        if system32 {
            GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        } else {
            GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        }
    };
    if length == 0 {
        // SAFETY: GetLastError takes no arguments.
        let code = unsafe { GetLastError() };
        return Err(io_error(format!(
            "the system directory cannot be read; Win32 error {code}"
        )));
    }
    if length as usize >= buffer.len() {
        return Err(io_error("the system directory path is too long"));
    }
    let text = String::from_utf16_lossy(&buffer[..length as usize]);
    let path = PathBuf::from(text);
    if !path.is_absolute() || has_unc_prefix(&path) {
        return Err(io_error(
            "the system directory must be an absolute local path",
        ));
    }
    Ok(path)
}

fn has_unc_prefix(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(
                prefix.kind(),
                Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
            )
    )
}

/// Validates that a verifier script lives in an administrator-protected root.
///
/// The script must be an absolute regular file without reparse points, under
/// protected_root. The owner must be SYSTEM, Administrators or
/// TrustedInstaller; the interactive installing user is rejected. Every
/// effective (not INHERIT_ONLY) write/delete ACE must belong to SYSTEM,
/// Administrators, TrustedInstaller or CREATOR OWNER; inherited DACLs are
/// accepted. Ancestors are checked up to, but not including, the drive root.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for any shape or ACL mismatch.
pub fn validate_verifier_script(
    script: &Path,
    protected_root: &Path,
) -> Result<PathBuf, ServiceControlError> {
    // current_exe().parent() is the CLI package directory, not the install
    // root this installer creates. The release layout must place the CLI and
    // verifier in an admin-created protected directory (for example below
    // Program Files). Its owner may be the installing administrator, but every
    // write ACE must still be SYSTEM/Administrators only.
    let canonical = validate_verifier_script_object(script, protected_root)?;
    require_protected_ancestry(&canonical)?;
    Ok(canonical)
}

/// Validates the verifier script shape and object ACL without the ancestor
/// walk.
///
/// Production [validate_verifier_script] calls this first, then checks every
/// ancestor. The object owner must be SYSTEM, Administrators or
/// TrustedInstaller, with the restricted write DACL.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a relative, missing, reparse,
/// outside-root or unprotected script.
pub fn validate_verifier_script_object(
    script: &Path,
    protected_root: &Path,
) -> Result<PathBuf, ServiceControlError> {
    validate_verifier_script_inner(script, protected_root, false, false)
}

/// Test-only variant that skips the real ancestor walk.
///
/// Production callers use [validate_verifier_script]. The pure
/// [verifier_acl_policy] helper covers the owner and ACE policy, so this entry
/// point lets non-elevated tests exercise path and ACL checks in a temporary
/// tree without weakening production.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn validate_verifier_script_for_test(
    script: &Path,
    protected_root: &Path,
) -> Result<PathBuf, ServiceControlError> {
    validate_verifier_script_inner(script, protected_root, false, true)
}

fn validate_verifier_script_inner(
    script: &Path,
    protected_root: &Path,
    check_ancestors: bool,
    allow_current_owner: bool,
) -> Result<PathBuf, ServiceControlError> {
    if !script.is_absolute() {
        return Err(io_error(format!(
            "the WinDivert verifier script {} must be an absolute path",
            script.display()
        )));
    }
    if !protected_root.is_absolute() {
        return Err(io_error(format!(
            "the WinDivert verifier protected root {} must be an absolute path",
            protected_root.display()
        )));
    }
    validate_local_filesystem_path(script, "the WinDivert verifier script")?;
    validate_local_filesystem_path(protected_root, "the WinDivert verifier protected root")?;
    require_regular_file_path(script, "the WinDivert verifier script")?;
    if !is_plain_directory(protected_root)? {
        return Err(io_error(format!(
            "the WinDivert verifier protected root {} must be a plain directory",
            protected_root.display()
        )));
    }
    let canonical_root = std::fs::canonicalize(protected_root).map_err(|error| {
        io_error(format!(
            "the WinDivert verifier protected root {} cannot be resolved: {error}",
            protected_root.display()
        ))
    })?;
    let canonical_script = std::fs::canonicalize(script).map_err(|error| {
        io_error(format!(
            "the WinDivert verifier script {} cannot be resolved: {error}",
            script.display()
        ))
    })?;
    if !canonical_script.starts_with(&canonical_root) || canonical_script == canonical_root {
        return Err(io_error(format!(
            "the WinDivert verifier script {} is outside the protected root {}",
            script.display(),
            protected_root.display()
        )));
    }
    require_verifier_object_acl(&canonical_root, allow_current_owner)?;
    require_verifier_object_acl(&canonical_script, allow_current_owner)?;
    if check_ancestors {
        require_protected_ancestry(&canonical_script)?;
    }
    Ok(canonical_script)
}

const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const INHERIT_ONLY_ACE: u8 = 0x08;

fn require_staging_root_acl(path: &Path) -> Result<(), ServiceControlError> {
    // The staging root is the install data root created by this elevated
    // installer; its owner may be the installing administrator. It is not the
    // verifier deployment root, so only the write ACE policy remains strict.
    let mut allowed = allowed_verifier_owners();
    if let Ok(sid) = crate::ipc_server::current_user_sid() {
        allowed.push(sid);
    }
    let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
    let security = read_path_security(path)?;
    verifier_acl_policy(&security.owner_sid, &security.aces, &allowed).map_err(|error| {
        io_error(format!(
            "{} is not a protected staging root: {error}",
            path.display()
        ))
    })
}

fn require_verifier_object_acl(
    path: &Path,
    allow_current_owner: bool,
) -> Result<(), ServiceControlError> {
    let security = read_path_security(path)?;
    let mut allowed = vec![
        "S-1-5-18".to_owned(),
        "S-1-5-32-544".to_owned(),
        TRUSTED_INSTALLER_SID.to_owned(),
    ];
    if allow_current_owner {
        if let Ok(sid) = crate::ipc_server::current_user_sid() {
            allowed.push(sid);
        }
    }
    let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
    verifier_acl_policy(&security.owner_sid, &security.aces, &allowed).map_err(|error| {
        io_error(format!(
            "{} is not administrator-protected: {error}",
            path.display()
        ))
    })
}

/// Validates an ancestor directory for the verifier path walk.
///
/// Normal Program Files ancestors are owned by TrustedInstaller and may carry
/// inherited CREATOR OWNER entries. INHERIT_ONLY_ACE entries do not apply to
/// the object itself and are ignored.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for an unprivileged owner, an effective
/// write ACE from an unprivileged SID, or an unreadable descriptor.
pub fn validate_ancestor_path(path: &Path) -> Result<(), ServiceControlError> {
    let security = read_path_security(path)?;
    let allowed = allowed_ancestor_owners();
    let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
    verifier_acl_policy(&security.owner_sid, &security.aces, &allowed).map_err(|error| {
        io_error(format!(
            "{} is not a trusted ancestor: {error}",
            path.display()
        ))
    })
}

/// Pure ACL policy used for the verifier root, script and every ancestor.
///
/// The owner must be one of allowed_owner_sids. Every effective (not
/// INHERIT_ONLY) ACE with write, delete or delete-child rights must belong to
/// SYSTEM, Administrators, TrustedInstaller or CREATOR OWNER. The object owner
/// is checked separately and is not trusted to grant itself write access.
/// Inherited ACEs are welcome when they satisfy that rule; SE_DACL_PROTECTED is
/// not required because a normal Program Files child inherits its DACL.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for an unprivileged owner or a writable
/// ACE owned by another SID.
pub fn write_aces_are_trusted(aces: &[PathAce]) -> Result<(), ServiceControlError> {
    const WRITE_ACCESS_MASK: u32 = 0x4000_0000
        | 0x1000_0000
        | 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000;
    for ace in aces {
        if ace.flags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        if ace.mask & WRITE_ACCESS_MASK == 0 {
            continue;
        }
        let trusted = ace.sid == "S-1-5-18"
            || ace.sid == "S-1-5-32-544"
            || ace.sid == TRUSTED_INSTALLER_SID
            || ace.sid == CREATOR_OWNER_SID;
        if !trusted {
            return Err(io_error(format!(
                "the ACL grants write access to {}, not only trusted Windows subjects",
                ace.sid
            )));
        }
    }
    Ok(())
}

/// Applies the owner allow-list and the trusted write-ACE policy.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a disallowed owner or a write ACE
/// granted to a subject outside SYSTEM, Administrators, TrustedInstaller or
/// CREATOR OWNER.
pub fn verifier_acl_policy(
    owner_sid: &str,
    aces: &[PathAce],
    allowed_owner_sids: &[&str],
) -> Result<(), ServiceControlError> {
    if !allowed_owner_sids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(owner_sid))
    {
        return Err(io_error(format!(
            "the owner {owner_sid} is not in the allowed owner set"
        )));
    }
    write_aces_are_trusted(aces)
}

fn allowed_verifier_owners() -> Vec<String> {
    vec!["S-1-5-18".to_owned(), "S-1-5-32-544".to_owned()]
}

fn allowed_ancestor_owners() -> Vec<String> {
    let mut owners = allowed_verifier_owners();
    for sid in [TRUSTED_INSTALLER_SID, CREATOR_OWNER_SID] {
        owners.push(sid.to_owned());
    }
    owners
}

fn require_protected_ancestry(script: &Path) -> Result<(), ServiceControlError> {
    reject_reparse_components(script)?;
    let mut current = script.parent();
    while let Some(directory) = current {
        // The drive root is the trusted boundary; checking it would reject
        // normal Program Files deployments that inherit create rights there.
        if directory.parent().is_none() {
            break;
        }
        validate_ancestor_path(directory)?;
        current = directory.parent();
    }
    Ok(())
}

/// Verifies only the archive SHA-256 and size against the anchor.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a missing file, a non-regular file or
/// a hash/size mismatch.
pub fn verify_archive_pin(
    package: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    let (sha256, size) = sha256_file_hex(package)?;
    if !sha256.eq_ignore_ascii_case(&anchor.package_sha256) || size != anchor.package_size {
        return Err(io_error(format!(
            "{} does not match the pinned archive SHA-256 or size",
            package.display()
        )));
    }
    Ok(())
}

/// Runs the Task 8 PowerShell verifier and unpacks the accepted archive.
#[derive(Debug)]
pub struct ScriptWindivertVerifier {
    script: PathBuf,
    protected_root: PathBuf,
    system: SystemPowerShell,
    staging_root: PathBuf,
    #[cfg(debug_assertions)]
    test_existing_staging: bool,
    #[cfg(debug_assertions)]
    test_skip_ancestors: bool,
    #[cfg(debug_assertions)]
    test_plain_staging: bool,
}

impl ScriptWindivertVerifier {
    /// Creates a verifier around a protected Task 8 script.
    ///
    /// The script path and its ACL are validated before the first use and
    /// again before every verification. PowerShell is always the fixed
    /// system path under System32.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for an unprotected script or a
    /// missing fixed PowerShell.
    pub fn new(
        script: PathBuf,
        protected_root: PathBuf,
        staging_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script(&script, &protected_root)?;
        if !is_plain_directory(&staging_root)? {
            return Err(io_error(format!(
                "the WinDivert staging root {} must be a plain directory",
                staging_root.display()
            )));
        }
        require_staging_root_acl(&staging_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root,
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: false,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Creates a verifier for an already-created staging directory.
    ///
    /// The pre-install verification path creates the protected stage before
    /// any final root exists, then calls [Self::verify_in_staging]. No nested
    /// stage is created, so a successful or failed verification leaves no
    /// empty stage behind.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for an unprotected script or a
    /// missing fixed PowerShell.
    pub fn new_prepared_staging(
        script: PathBuf,
        protected_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script(&script, &protected_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root: PathBuf::new(),
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: false,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Verifies a package in an already-created protected staging directory.
    ///
    /// The guard is moved into the verified package, so the stage stays locked
    /// until the package is dropped and then is removed with it.
    ///
    /// # Errors
    ///
    /// Forwards every verification failure.
    pub fn verify_in_staging(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        staging: ProtectedStaging,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let path = staging.path().to_path_buf();
        let checked = (|| -> Result<(), ServiceControlError> {
            if !is_plain_directory(&staging)? {
                return Err(io_error(format!(
                    "the staging root {} must be a plain directory",
                    staging.display()
                )));
            }
            require_staging_root_acl(&staging)
        })();
        if let Err(error) = checked {
            let expected = Some(staging.identity());
            let (_path, lock, _identity) = staging.into_parts();
            let _ = cleanup_staging(&path, Some(lock), expected);
            return Err(error);
        }
        self.verify_with_mode(package, anchor, false, Some(staging))
    }

    /// Test seam: builds a production-shaped verifier for an externally
    /// created staging directory without the elevated ancestor policy.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test_prepared_staging(
        script: PathBuf,
        protected_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script_for_test(&script, &protected_root)?;
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root: PathBuf::new(),
            #[cfg(debug_assertions)]
            test_existing_staging: false,
            #[cfg(debug_assertions)]
            test_skip_ancestors: true,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Test seam: builds a verifier around a synthetic protected script and an
    /// existing writable staging directory.
    ///
    /// Production uses [ScriptWindivertVerifier::new]. This entry point skips
    /// only the real ancestor/ACL policy for a non-elevated test tree; the
    /// script, archive pin, extraction, argument passing and JSON validation
    /// are the production path.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test(
        script: PathBuf,
        protected_root: PathBuf,
        staging_root: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let script = validate_verifier_script_for_test(&script, &protected_root)?;
        if !is_plain_directory(&staging_root)? {
            return Err(io_error(format!(
                "the test staging root {} must be a plain directory",
                staging_root.display()
            )));
        }
        Ok(Self {
            script,
            protected_root,
            system: system_powershell()?,
            staging_root,
            test_existing_staging: true,
            #[cfg(debug_assertions)]
            test_skip_ancestors: true,
            #[cfg(debug_assertions)]
            test_plain_staging: false,
        })
    }

    /// Creates a debug-only verifier that exercises the production fresh
    /// staging path.
    ///
    /// The first staging directory is created under `staging_parent`; on
    /// failure it must not survive. The owner/ancestor checks are relaxed the
    /// same way as [Self::for_test].
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn for_test_fresh_staging(
        script: PathBuf,
        protected_root: PathBuf,
        staging_parent: PathBuf,
    ) -> Result<Self, ServiceControlError> {
        let mut verifier = Self::for_test(script, protected_root, staging_parent)?;
        verifier.test_existing_staging = false;
        verifier.test_plain_staging = true;
        Ok(verifier)
    }

    /// Returns the fixed PowerShell executable used by this verifier.
    #[must_use]
    pub fn powershell(&self) -> &Path {
        &self.system.powershell
    }

    /// Returns the validated verifier script.
    #[must_use]
    pub fn script(&self) -> &Path {
        &self.script
    }

    /// Diagnostic-only directory verification.
    ///
    /// Accepts an extracted directory with -AllowUnverifiedDirectory. The
    /// result must never be written as an install record and is not reachable
    /// from [WindivertPackageVerifier::verify] or the service install path.
    ///
    /// # Errors
    ///
    /// Forwards [ScriptWindivertVerifier::verify_with_mode].
    pub fn verify_directory_diagnostic(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        self.verify_with_mode(package, anchor, true, None)
    }

    fn verify_with_mode(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        allow_directory: bool,
        provided_staging: Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let mut provided = provided_staging;
        let result = self.verify_with_mode_inner(package, anchor, allow_directory, &mut provided);
        if result.is_err() {
            if let Some(guard) = provided.take() {
                let expected = Some(guard.identity());
                let (path, lock, _identity) = guard.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
            }
        }
        result
    }

    fn verify_with_mode_inner(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        allow_directory: bool,
        provided_staging: &mut Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        validate_windivert_anchor(anchor)?;
        #[cfg(debug_assertions)]
        let script = if self.test_skip_ancestors {
            validate_verifier_script_for_test(&self.script, &self.protected_root)?
        } else {
            validate_verifier_script(&self.script, &self.protected_root)?
        };
        #[cfg(not(debug_assertions))]
        let script = validate_verifier_script(&self.script, &self.protected_root)?;
        require_regular_file_path(&self.system.powershell, "the system PowerShell")?;

        let kind = package_kind(package)?;
        if kind == WindivertPackageKind::Directory && !allow_directory {
            return Err(io_error(format!(
                "{} is an extracted directory; installation accepts only a .zip archive with a verified SHA-256",
                package.display()
            )));
        }

        #[cfg(debug_assertions)]
        let mut staging_guard = match provided_staging.take() {
            Some(staging) => Some(staging),
            None if self.test_existing_staging => None,
            None if self.test_plain_staging => {
                Some(create_test_staging_directory(&self.staging_root)?)
            }
            None => Some(create_protected_staging_directory(&self.staging_root)?),
        };
        #[cfg(not(debug_assertions))]
        let mut staging_guard = match provided_staging.take() {
            Some(staging) => Some(staging),
            None => Some(create_protected_staging_directory(&self.staging_root)?),
        };
        let staging = staging_guard.as_ref().map_or_else(
            || self.staging_root.clone(),
            |guard| guard.path().to_path_buf(),
        );
        let result =
            self.verify_staged(package, anchor, kind, &staging, &script, &mut staging_guard);
        if result.is_err() {
            if let Some(guard) = staging_guard.take() {
                let expected = Some(guard.identity());
                let (path, lock, _identity) = guard.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
            }
        }
        result
    }

    /// Verifies only the archive SHA-256 and size against the anchor.
    ///
    /// The verifier calls this after copying the source into protected staging
    /// and before extraction or running the verifier script.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for a missing file, a non-regular file or
    /// a hash/size mismatch.
    pub fn verify_archive_pin(
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<(), ServiceControlError> {
        let (sha256, size) = sha256_file_hex(package)?;
        if !sha256.eq_ignore_ascii_case(&anchor.package_sha256) || size != anchor.package_size {
            return Err(io_error(format!(
                "{} does not match the pinned archive SHA-256 or size",
                package.display()
            )));
        }
        Ok(())
    }

    fn verify_staged(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
        kind: WindivertPackageKind,
        staging: &Path,
        script: &Path,
        staging_guard: &mut Option<ProtectedStaging>,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        let documents = staging.join("install-root");
        std::fs::create_dir(&documents).map_err(|error| {
            io_error(format!(
                "the temporary WinDivert install root {} cannot be created: {error}",
                documents.display()
            ))
        })?;
        write_new_file(
            &documents.join(WINDIVERT_NOTICE_FILE),
            WINDIVERT_NOTICE_TEXT.as_bytes(),
        )?;
        write_new_file(
            &documents.join(WINDIVERT_SOURCE_OFFER_FILE),
            WINDIVERT_SOURCE_OFFER_TEXT.as_bytes(),
        )?;
        // Protect the staged documents before the elevated verifier reads
        // them. Writing first keeps the staging usable by a non-elevated test
        // process; the DACL is already restrictive when PowerShell starts.
        set_dacl_sddl(&documents, INSTALL_ROOT_SDDL)?;

        let script_package = match kind {
            WindivertPackageKind::Zip => {
                let archive = staging.join("package.zip");
                copy_archive_capped(package, &archive, MAX_ARCHIVE_BYTES)?;
                verify_archive_pin(&archive, anchor)?;
                inspect_zip_limits(&archive, MAX_ZIP_ENTRIES, MAX_EXTRACTED_BYTES)?;
                let root = staging.join("package");
                extract_zip(&self.system, &archive, &root, staging)?;
                archive
            }
            WindivertPackageKind::Directory => std::fs::canonicalize(package).map_err(|error| {
                io_error(format!(
                    "WinDivert package {} cannot be resolved: {error}",
                    package.display()
                ))
            })?,
        };
        let package_root = match kind {
            WindivertPackageKind::Zip => staging.join("package"),
            WindivertPackageKind::Directory => script_package.clone(),
        };
        let package_root = std::fs::canonicalize(&package_root).map_err(|error| {
            io_error(format!(
                "WinDivert package root {} cannot be resolved: {error}",
                package_root.display()
            ))
        })?;
        if !is_plain_directory(&package_root)? {
            return Err(io_error(format!(
                "WinDivert package root {} must be a plain directory",
                package_root.display()
            )));
        }

        let anchor_file = TempAnchor::write(anchor, staging)?;
        let mut command = Command::new(&self.system.powershell);
        sanitize_powershell_environment(&mut command, &self.system, staging);
        command.current_dir(&self.system.system_directory);
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(script)
            .arg("-PackagePath")
            .arg(&script_package)
            .arg("-TrustAnchorPath")
            .arg(anchor_file.path())
            .arg("-InstallRoot")
            .arg(&documents);
        if kind == WindivertPackageKind::Directory {
            command.arg("-AllowUnverifiedDirectory");
        }
        let output = command.output().map_err(|error| {
            io_error(format!(
                "the WinDivert verifier cannot be started with {}: {error}",
                self.system.powershell.display()
            ))
        })?;
        if !output.status.success() {
            return Err(io_error(format!(
                "WinDivert package verification failed: {}",
                short_process_message(&output.stderr, &output.stdout)
            )));
        }

        let stdout = decode_console_output_strict(&output.stdout)?;
        let json = stdout.trim().trim_start_matches('\u{feff}').trim();
        let result: ScriptOutput = serde_json::from_str(json).map_err(|error| {
            io_error(format!(
                "the WinDivert verifier returned unreadable JSON: {error}"
            ))
        })?;
        validate_script_result(&result, kind, anchor)?;

        let dll = verified_binary(&package_root, &result, &anchor.x64.dll_name, anchor)?;
        let sys = verified_binary(&package_root, &result, &anchor.x64.sys_name, anchor)?;
        let license = verified_document(&package_root, &result.documents.license)?;
        let notice = verified_document(&documents, &anchor.notice_file)?;
        let source_offer = verified_document(&documents, &anchor.source_offer_file)?;
        let notice_pin = sha256_bytes_hex(WINDIVERT_NOTICE_TEXT.as_bytes())?;
        let offer_pin = sha256_bytes_hex(WINDIVERT_SOURCE_OFFER_TEXT.as_bytes())?;
        if !notice.sha256.eq_ignore_ascii_case(&notice_pin.0)
            || !source_offer.sha256.eq_ignore_ascii_case(&offer_pin.0)
        {
            return Err(io_error(
                "the staged WinDivert notice or source offer changed during verification",
            ));
        }
        let files = vec![dll, sys, license, notice, source_offer];
        reject_unexpected_binaries(&package_root, anchor)?;

        let observed_thumbprint = result
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.sys_name))
            .and_then(|file| file.publisher_thumbprint.clone())
            .ok_or_else(|| io_error("the WinDivert verifier reported no SYS thumbprint"))?;
        Ok(VerifiedWindivertPackage::new(
            kind,
            if kind == WindivertPackageKind::Zip {
                Some(anchor.package_sha256.to_ascii_lowercase())
            } else {
                None
            },
            if kind == WindivertPackageKind::Zip {
                Some(anchor.package_size)
            } else {
                None
            },
            package_root,
            files,
            observed_thumbprint,
        )
        .with_documents_root(documents)
        .with_warnings(result.warnings.clone())
        .with_staging_opt(Some(staging.to_path_buf()))
        .with_staging_guard(staging_guard.take(), stage_identity(staging)))
    }
}

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 4096;

/// Copies a source archive into protected staging with a hard byte cap.
///
/// Hashing and extraction later use the copy, so replacing the caller's source
/// after this call cannot change what is verified or extracted.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the source is missing, larger than
/// the cap, or the copy fails.
pub fn copy_archive_capped(
    source: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<(), ServiceControlError> {
    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        io_error(format!(
            "WinDivert package {} cannot be inspected: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(format!(
            "WinDivert package {} must be a regular file",
            source.display()
        )));
    }
    if metadata.len() > max_bytes {
        return Err(io_error(format!(
            "WinDivert package {} is larger than the {max_bytes}-byte cap",
            source.display()
        )));
    }
    let mut input = StdFile::open(source)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", source.display())))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            io_error(format!(
                "{} cannot be created: {error}",
                destination.display()
            ))
        })?;
    let result = (|| -> Result<(), ServiceControlError> {
        let mut total = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = input.read(&mut buffer).map_err(|error| {
                io_error(format!("{} cannot be read: {error}", source.display()))
            })?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > max_bytes {
                return Err(io_error(format!(
                    "WinDivert package {} grew beyond the {max_bytes}-byte cap",
                    source.display()
                )));
            }
            std::io::Write::write_all(&mut output, &buffer[..read]).map_err(|error| {
                io_error(format!(
                    "{} cannot be written: {error}",
                    destination.display()
                ))
            })?;
        }
        output.sync_all().map_err(|error| {
            io_error(format!(
                "{} cannot be flushed: {error}",
                destination.display()
            ))
        })
    })();
    if result.is_err() {
        drop(output);
        let _ = std::fs::remove_file(destination);
    }
    result
}

/// Reads the ZIP central directory and enforces entry-count and uncompressed
/// size limits before extraction.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a malformed archive, unsupported
/// Zip64, too many entries or too much uncompressed data.
pub fn inspect_zip_limits(
    archive: &Path,
    max_entries: usize,
    max_total: u64,
) -> Result<(), ServiceControlError> {
    let bytes = std::fs::read(archive)
        .map_err(|error| io_error(format!("{} cannot be read: {error}", archive.display())))?;
    if bytes.len() < 22 {
        return Err(io_error("the WinDivert ZIP has no end record"));
    }
    let search_start = bytes.len().saturating_sub(65_557);
    let eocd = (search_start..=bytes.len() - 22)
        .rev()
        .find(|offset| bytes[*offset..*offset + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| io_error("the WinDivert ZIP has no end record"))?;
    let entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let central_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]);
    let central_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if entries == 0xffff || central_size == u32::MAX || central_offset == u32::MAX as usize {
        return Err(io_error("Zip64 WinDivert archives are not supported"));
    }
    if entries > max_entries {
        return Err(io_error(format!(
            "the WinDivert ZIP has {entries} entries, over the {max_entries} cap"
        )));
    }
    let central_end = central_offset
        .checked_add(central_size as usize)
        .ok_or_else(|| io_error("the WinDivert ZIP central directory overflows"))?;
    if central_end > bytes.len() {
        return Err(io_error("the WinDivert ZIP central directory is truncated"));
    }
    let mut offset = central_offset;
    let mut total = 0u64;
    for _ in 0..entries {
        if offset + 46 > central_end || bytes[offset..offset + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(io_error("the WinDivert ZIP central directory is malformed"));
        }
        let uncompressed = u32::from_le_bytes([
            bytes[offset + 24],
            bytes[offset + 25],
            bytes[offset + 26],
            bytes[offset + 27],
        ]);
        if uncompressed == u32::MAX {
            return Err(io_error("Zip64 WinDivert archives are not supported"));
        }
        total = total.saturating_add(u64::from(uncompressed));
        if total > max_total {
            return Err(io_error(format!(
                "the WinDivert ZIP expands beyond the {max_total}-byte cap"
            )));
        }
        let name_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[offset + 30], bytes[offset + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[offset + 32], bytes[offset + 33]]) as usize;
        offset = offset
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or_else(|| io_error("the WinDivert ZIP central directory overflows"))?;
    }
    Ok(())
}

impl WindivertPackageVerifier for ScriptWindivertVerifier {
    fn verify(
        &self,
        package: &Path,
        anchor: &WindivertTrustAnchor,
    ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
        self.verify_with_mode(package, anchor, false, None)
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ServiceControlError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| io_error(format!("{} cannot be created: {error}", path.display())))?;
    let written = std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(path);
        return Err(io_error(format!(
            "{} cannot be written: {error}",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ScriptOutput {
    ok: bool,
    package_type: String,
    package_sha256: Option<String>,
    package_size: Option<u64>,
    package_sha256_verified: bool,
    #[serde(default)]
    warnings: Vec<String>,
    files: Vec<ScriptFile>,
    documents: ScriptDocuments,
}

#[derive(Debug, Deserialize)]
struct ScriptFile {
    name: String,
    relative_path: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    authenticode: Option<String>,
    #[serde(default)]
    publisher_thumbprint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScriptDocuments {
    license: String,
    source_offer: String,
    notice: String,
}

fn package_kind(package: &Path) -> Result<WindivertPackageKind, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(package).map_err(|error| {
        io_error(format!(
            "WinDivert package {} is unavailable: {error}",
            package.display()
        ))
    })?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(
            "the WinDivert package must not be a reparse point",
        ));
    }
    if metadata.is_dir() {
        return Ok(WindivertPackageKind::Directory);
    }
    if !metadata.is_file() {
        return Err(io_error(
            "the WinDivert package must be a .zip file or a directory",
        ));
    }
    if !package
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
    {
        return Err(io_error("a WinDivert package file must be a .zip archive"));
    }
    Ok(WindivertPackageKind::Zip)
}

fn validate_script_result(
    result: &ScriptOutput,
    kind: WindivertPackageKind,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    if !result.ok {
        return Err(io_error("the WinDivert verifier did not report success"));
    }
    match kind {
        WindivertPackageKind::Zip => {
            if result.package_type != "zip" || !result.package_sha256_verified {
                return Err(io_error(
                    "the WinDivert verifier did not verify the archive digest",
                ));
            }
            if result
                .package_sha256
                .as_deref()
                .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchor.package_sha256))
            {
                return Err(io_error(
                    "the WinDivert verifier reported a different archive SHA-256",
                ));
            }
            if result.package_size != Some(anchor.package_size) {
                return Err(io_error(
                    "the WinDivert verifier reported a different archive size",
                ));
            }
        }
        WindivertPackageKind::Directory => {
            if result.package_type != "unverified-directory" || result.package_sha256_verified {
                return Err(io_error(
                    "the WinDivert verifier did not report an extracted directory",
                ));
            }
        }
    }

    for name in [&anchor.x64.dll_name, &anchor.x64.sys_name] {
        let matches = result
            .files
            .iter()
            .filter(|file| file.name.eq_ignore_ascii_case(name))
            .count();
        if matches != 1 {
            return Err(io_error(format!(
                "the WinDivert verifier reported {matches} copies of {name:?}"
            )));
        }
    }
    let dll = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.dll_name))
        .ok_or_else(|| io_error("the WinDivert verifier reported no DLL"))?;
    let sys = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(&anchor.x64.sys_name))
        .ok_or_else(|| io_error("the WinDivert verifier reported no SYS"))?;
    // The protected Task 8 script is the signature authority. Rust checks its
    // reported Authenticode state and publisher thumbprint against the pinned
    // anchor instead of pretending to perform a second signature check.
    if dll.authenticode.as_deref() != Some(anchor.x64.dll_authenticode.as_str()) {
        return Err(io_error(
            "the WinDivert verifier reported an unexpected DLL Authenticode state",
        ));
    }
    if sys.authenticode.as_deref() != Some("Valid") {
        return Err(io_error(
            "the WinDivert verifier did not report a Valid SYS signature",
        ));
    }
    if sys
        .publisher_thumbprint
        .as_deref()
        .is_none_or(|observed| !observed.eq_ignore_ascii_case(&anchor.x64.publisher_thumbprint))
    {
        return Err(io_error(
            "the WinDivert verifier reported a different publisher thumbprint",
        ));
    }
    if !result
        .documents
        .license
        .eq_ignore_ascii_case(&anchor.license_file)
        || !result
            .documents
            .notice
            .eq_ignore_ascii_case(&anchor.notice_file)
        || !result
            .documents
            .source_offer
            .eq_ignore_ascii_case(&anchor.source_offer_file)
    {
        return Err(io_error(
            "the WinDivert verifier reported different document names",
        ));
    }
    Ok(())
}

fn verified_binary(
    root: &Path,
    result: &ScriptOutput,
    name: &str,
    anchor: &WindivertTrustAnchor,
) -> Result<VerifiedWindivertFile, ServiceControlError> {
    let entry = result
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| io_error(format!("the WinDivert package is missing {name:?}")))?;
    let path = resolve_relative_entry(root, &entry.relative_path, name)?;
    let (sha256, size) = sha256_file_hex(&path)?;
    let (pinned_hash, pinned_size) = if name.eq_ignore_ascii_case(&anchor.x64.dll_name) {
        (&anchor.x64.dll_sha256, anchor.x64.dll_size)
    } else {
        (&anchor.x64.sys_sha256, anchor.x64.sys_size)
    };
    if !sha256.eq_ignore_ascii_case(pinned_hash) || size != pinned_size {
        return Err(io_error(format!(
            "{name} does not match the pinned SHA-256 or size"
        )));
    }
    if !entry.sha256.eq_ignore_ascii_case(&sha256) || entry.size != size {
        return Err(io_error(format!(
            "the WinDivert verifier reported different bytes for {name}"
        )));
    }
    Ok(VerifiedWindivertFile::new(
        name.to_owned(),
        path,
        sha256,
        size,
    ))
}

fn verified_document(
    root: &Path,
    name: &str,
) -> Result<VerifiedWindivertFile, ServiceControlError> {
    let path = find_unique_regular_file(root, name)?;
    let (sha256, size) = sha256_file_hex(&path)?;
    if size == 0 {
        return Err(io_error(format!(
            "the WinDivert document {name:?} is empty"
        )));
    }
    Ok(VerifiedWindivertFile::new(
        name.to_owned(),
        path,
        sha256,
        size,
    ))
}

fn resolve_relative_entry(
    root: &Path,
    relative: &str,
    label: &str,
) -> Result<PathBuf, ServiceControlError> {
    let relative = Path::new(relative);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        || relative.as_os_str().is_empty()
    {
        return Err(io_error(format!(
            "the WinDivert verifier reported an unsafe path for {label}"
        )));
    }
    let candidate = root.join(relative);
    let canonical_root = std::fs::canonicalize(root).map_err(|error| {
        io_error(format!(
            "WinDivert package root {} cannot be resolved: {error}",
            root.display()
        ))
    })?;
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| {
        io_error(format!(
            "{label} {} is unavailable: {error}",
            candidate.display()
        ))
    })?;
    if !canonical.starts_with(&canonical_root) {
        return Err(io_error(format!(
            "{label} resolves outside the WinDivert package"
        )));
    }
    require_regular_file_path(&canonical, label)?;
    Ok(canonical)
}

fn find_unique_regular_file(root: &Path, name: &str) -> Result<PathBuf, ServiceControlError> {
    let mut found = Vec::new();
    collect_named_files(root, name, 0, &mut found)?;
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(io_error(format!(
            "the WinDivert package is missing the required file {name:?}"
        ))),
        count => Err(io_error(format!(
            "the WinDivert package contains {count} copies of {name:?}"
        ))),
    }
}

fn collect_named_files(
    directory: &Path,
    name: &str,
    depth: usize,
    found: &mut Vec<PathBuf>,
) -> Result<(), ServiceControlError> {
    if depth > 8 {
        return Err(io_error("the WinDivert package directory tree is too deep"));
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        io_error(format!(
            "WinDivert package directory {} cannot be listed: {error}",
            directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "WinDivert package directory {} cannot be listed: {error}",
                directory.display()
            ))
        })?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            io_error(format!(
                "{} cannot be inspected: {error}",
                entry.path().display()
            ))
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(format!(
                "{} is a reparse point; the WinDivert package must be plain",
                entry.path().display()
            )));
        }
        if metadata.is_dir() {
            collect_named_files(&entry.path(), name, depth + 1, found)?;
        } else if metadata.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|file_name| file_name.eq_ignore_ascii_case(name))
        {
            found.push(entry.path());
        }
    }
    Ok(())
}

fn reject_unexpected_binaries(
    root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    let mut allowed = vec![
        anchor.x64.dll_name.to_ascii_lowercase(),
        anchor.x64.sys_name.to_ascii_lowercase(),
    ];
    allowed.extend(
        anchor
            .x64
            .allowed_extra_binary_names
            .iter()
            .map(|name| name.to_ascii_lowercase()),
    );
    reject_unexpected_binaries_in(root, &allowed, 0)
}

fn reject_unexpected_binaries_in(
    directory: &Path,
    allowed: &[String],
    depth: usize,
) -> Result<(), ServiceControlError> {
    if depth > 8 {
        return Err(io_error("the WinDivert package directory tree is too deep"));
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        io_error(format!(
            "WinDivert package directory {} cannot be listed: {error}",
            directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "WinDivert package directory {} cannot be listed: {error}",
                directory.display()
            ))
        })?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            io_error(format!(
                "{} cannot be inspected: {error}",
                entry.path().display()
            ))
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(format!(
                "{} is a reparse point; the WinDivert package must be plain",
                entry.path().display()
            )));
        }
        if metadata.is_dir() {
            reject_unexpected_binaries_in(&entry.path(), allowed, depth + 1)?;
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_ascii_lowercase) else {
            return Err(io_error(
                "the WinDivert package contains a non-Unicode file name",
            ));
        };
        let binary = name.ends_with(".dll") || name.ends_with(".sys");
        if binary && !allowed.contains(&name) {
            return Err(io_error(format!(
                "the WinDivert package contains an unexpected binary {name:?}"
            )));
        }
    }
    Ok(())
}

fn is_plain_directory(path: &Path) -> Result<bool, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    Ok(metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

fn require_regular_file_path(path: &Path, label: &str) -> Result<(), ServiceControlError> {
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

fn short_process_message(stderr: &[u8], stdout: &[u8]) -> String {
    let bytes = if stderr.iter().any(|byte| !byte.is_ascii_whitespace()) {
        stderr
    } else {
        stdout
    };
    let text = decode_console_output(bytes);
    let text = text.trim();
    if text.is_empty() {
        return "the verifier exited without a reason".to_owned();
    }
    text.chars().take(400).collect()
}

struct TempAnchor {
    path: PathBuf,
}

impl TempAnchor {
    fn write(anchor: &WindivertTrustAnchor, directory: &Path) -> Result<Self, ServiceControlError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let bytes = serde_json::to_vec_pretty(anchor)
            .map_err(|error| io_error(format!("trust anchor cannot be serialized: {error}")))?;
        for _ in 0..16 {
            let path = directory.join(format!(
                ".adpi-windivert-anchor-{}-{}.json",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let written =
                        std::io::Write::write_all(&mut file, &bytes).and_then(|()| file.sync_all());
                    if let Err(error) = written {
                        let _ = std::fs::remove_file(&path);
                        return Err(io_error(format!(
                            "the temporary trust anchor cannot be written: {error}"
                        )));
                    }
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error(format!(
                        "the temporary trust anchor cannot be created: {error}"
                    )))
                }
            }
        }
        Err(io_error(
            "a unique temporary trust anchor path cannot be created",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempAnchor {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Ownership marker written atomically when this installer creates a stage.
pub const STAGE_MARKER_FILE: &str = ".adpi-windivert-stage.json";
/// Lock file held open for the stage lifetime.
pub const STAGE_LOCK_FILE: &str = ".adpi-windivert-stage.lock";
/// Exact first line of the ownership marker.
pub const STAGE_MARKER_PREFIX: &str = "AdaptiveDPI WinDivert staging v2";

/// A staging directory that this process still owns.
///
/// The lock file is held open without sharing for the whole lifetime, so a
/// concurrent reaper can distinguish a live stage from a stale one without
/// trusting a process id. Dropping the value releases the lock; the directory
/// itself is removed by the verified package or by the explicit cleanup path.
#[derive(Debug)]
pub struct ProtectedStaging {
    path: PathBuf,
    _lock: StdFile,
    identity: StageIdentity,
}

impl ProtectedStaging {
    /// Returns the staging directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Directory identity captured at creation.
    #[must_use]
    pub fn identity(&self) -> StageIdentity {
        self.identity
    }

    /// Splits the guard into its path, held lock and identity.
    #[must_use]
    pub fn into_parts(self) -> (PathBuf, StdFile, StageIdentity) {
        (self.path, self._lock, self.identity)
    }
}

impl Deref for ProtectedStaging {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for ProtectedStaging {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

fn stage_marker_bytes() -> Vec<u8> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(
        "{STAGE_MARKER_PREFIX}\npid={}\nnonce={nonce}\n",
        std::process::id()
    )
    .into_bytes()
}

fn open_stage_lock(stage: &Path) -> Result<StdFile, ServiceControlError> {
    let path = stage.join(STAGE_LOCK_FILE);
    std::fs::OpenOptions::new()
        .access_mode(DELETE | GENERIC_WRITE)
        .create_new(true)
        .share_mode(0)
        .open(&path)
        .map_err(|error| {
            io_error(format!(
                "the staging lock {} cannot be created: {error}",
                path.display()
            ))
        })
}

fn finish_staging(
    path: PathBuf,
    protected: bool,
    identity_ok: bool,
) -> Result<ProtectedStaging, ServiceControlError> {
    #[cfg(not(debug_assertions))]
    let _ = protected;
    // A protected DACL grants write access only to SYSTEM and Administrators.
    // An elevated production installer can still write the marker; a
    // non-elevated debug test cannot. Grant the current user write access for
    // the two creation writes and restore the exact production DACL after.
    #[cfg(debug_assertions)]
    if protected {
        if let Ok(user) = crate::ipc_server::current_user_sid() {
            let temporary = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})");
            let _ = set_dacl_sddl(&path, &temporary);
        }
    }
    // Acquire and hold the lock before publishing the marker. A reaper can
    // then never observe an owned marker without a live lock holder.
    let created = (|| -> Result<StdFile, ServiceControlError> {
        let lock = open_stage_lock(&path)?;
        if let Err(error) = write_new_file(&path.join(STAGE_MARKER_FILE), &stage_marker_bytes()) {
            drop(lock);
            return Err(error);
        }
        Ok(lock)
    })();
    #[cfg(debug_assertions)]
    if protected {
        let _ = set_dacl_sddl(&path, INSTALL_ROOT_SDDL);
    }
    match created {
        Ok(lock) => {
            let identity = if identity_ok {
                stage_identity(&path)
            } else {
                None
            };
            let Some(identity) = identity else {
                drop(lock);
                let _ = cleanup_staging(&path, None, None);
                return Err(io_error(format!(
                    "the staging directory {} identity cannot be read",
                    path.display()
                )));
            };
            Ok(ProtectedStaging {
                path,
                _lock: lock,
                identity,
            })
        }
        Err(error) => {
            let _ = std::fs::remove_dir_all(&path);
            Err(error)
        }
    }
}

/// Creates a unique staging directory under an administrator-protected parent
/// with the installer DACL.
///
/// The directory is created with a D:P DACL: SYSTEM and Administrators have
/// full control, BUILTIN\Users only read/execute. It is not created in %TEMP%
/// and it never inherits a writable parent DACL.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the parent is not a plain directory
/// or the protected directory cannot be created.
pub fn create_protected_staging_directory(
    parent: &Path,
) -> Result<ProtectedStaging, ServiceControlError> {
    create_protected_staging_directory_with_hook(parent, |_| Ok(()), true)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn create_protected_staging_directory_for_test<F>(
    parent: &Path,
    hook: F,
) -> Result<ProtectedStaging, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    create_protected_staging_directory_with_hook(parent, hook, true)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn create_protected_staging_directory_with_identity_failure_for_test(
    parent: &Path,
) -> Result<ProtectedStaging, ServiceControlError> {
    create_protected_staging_directory_with_hook(parent, |_| Ok(()), false)
}

fn create_protected_staging_directory_with_hook<F>(
    parent: &Path,
    mut hook: F,
    identity_ok: bool,
) -> Result<ProtectedStaging, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    validate_local_filesystem_path(parent, "the staging parent")?;
    if !is_plain_directory(parent)? {
        return Err(io_error(format!(
            "the staging parent {} must be a plain directory",
            parent.display()
        )));
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let path = parent.join(format!(
            "adpi-windivert-stage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if std::fs::symlink_metadata(&path).is_ok() {
            continue;
        }
        #[cfg(debug_assertions)]
        let staging_sddl = INSTALL_ROOT_SDDL;
        #[cfg(not(debug_assertions))]
        let staging_sddl = STAGING_ROOT_SDDL;
        match create_secured_directory(&path, staging_sddl) {
            Ok(()) => {
                #[cfg(not(debug_assertions))]
                if !stage_owner_is_trusted(&path) {
                    let _ = std::fs::remove_dir_all(&path);
                    return Err(io_error(format!(
                        "the staging root {} was created with an untrusted owner",
                        path.display()
                    )));
                }
                if let Err(error) = hook(&path) {
                    let _ = std::fs::remove_dir_all(&path);
                    return Err(error);
                }
                return finish_staging(path, true, identity_ok);
            }
            Err(_) if std::fs::symlink_metadata(&path).is_ok() => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io_error(
        "a unique protected WinDivert staging directory cannot be created",
    ))
}

/// Protected staging DACL with an explicit Administrators owner.
pub const STAGING_ROOT_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)";

#[cfg(debug_assertions)]
fn create_test_staging_directory(parent: &Path) -> Result<ProtectedStaging, ServiceControlError> {
    validate_local_filesystem_path(parent, "the test staging parent")?;
    if !is_plain_directory(parent)? {
        return Err(io_error(format!(
            "the test staging parent {} must be a plain directory",
            parent.display()
        )));
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let path = parent.join(format!(
            "adpi-windivert-stage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if std::fs::symlink_metadata(&path).is_ok() {
            continue;
        }
        match std::fs::create_dir(&path) {
            Ok(()) => return finish_staging(path, false, true),
            Err(_) if std::fs::symlink_metadata(&path).is_ok() => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "{} cannot be created: {error}",
                    path.display()
                )))
            }
        }
    }
    Err(io_error(
        "a unique test WinDivert staging directory cannot be created",
    ))
}

fn extract_zip(
    system: &SystemPowerShell,
    archive: &Path,
    destination: &Path,
    temp_root: &Path,
) -> Result<(), ServiceControlError> {
    let script = "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
                  [System.IO.Compression.ZipFile]::ExtractToDirectory(\
                  $env:ADPI_WINDIVERT_ZIP, $env:ADPI_WINDIVERT_DEST)";
    let mut command = Command::new(&system.powershell);
    sanitize_powershell_environment(&mut command, system, temp_root);
    command.current_dir(temp_root);
    let output = command
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("ADPI_WINDIVERT_ZIP", archive)
        .env("ADPI_WINDIVERT_DEST", destination)
        .output()
        .map_err(|error| io_error(format!("the WinDivert archive cannot be unpacked: {error}")))?;
    if !output.status.success() {
        let _ = std::fs::remove_dir_all(destination);
        return Err(io_error(format!(
            "the WinDivert archive cannot be unpacked: {}",
            short_process_message(&output.stderr, &output.stdout)
        )));
    }
    Ok(())
}

fn sanitize_powershell_environment(
    command: &mut Command,
    system: &SystemPowerShell,
    temp_root: &Path,
) {
    let modules = system
        .system_directory
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("Modules");
    let ps_module_path = if modules.is_dir() {
        modules
    } else {
        PathBuf::new()
    };
    command
        .env_clear()
        .env("SystemRoot", &system.windows_directory)
        .env("windir", &system.windows_directory)
        .env("PSModulePath", ps_module_path)
        .env("TEMP", temp_root)
        .env("TMP", temp_root)
        .env("PATH", &system.system_directory);
}

/// Decodes redirected PowerShell 5.1 console output from the OEM code page.
///
/// PowerShell 5.1 writes redirected stdout/stderr in CP_OEMCP (for example
/// CP866 on a Russian system), not UTF-8. JSON with non-ASCII paths must be
/// decoded with the same code page before parsing.
#[must_use]
pub fn decode_console_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let Ok(length) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    // SAFETY: the input pointer is valid for length bytes and a zero-length
    // output buffer asks only for the required UTF-16 length.
    let needed = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), length, null_mut(), 0) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: the input is unchanged and the output buffer has exactly the
    // length requested by the previous call.
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            length,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    String::from_utf16_lossy(&wide[..written as usize])
}

/// Strictly decodes PowerShell redirected output from the OEM code page.
///
/// Unlike [decode_console_output], invalid bytes or malformed UTF-16 are an
/// error, so a damaged verifier result cannot silently become JSON.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when MultiByteToWideChar rejects a byte
/// sequence or the result is not valid UTF-16.
pub fn decode_console_output_strict(bytes: &[u8]) -> Result<String, ServiceControlError> {
    decode_code_page_strict(bytes, CP_OEMCP)
}

/// Strict code-page decoder used by the OEM console path and tests.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for invalid bytes or UTF-16 output.
pub fn decode_code_page_strict(
    bytes: &[u8],
    code_page: u32,
) -> Result<String, ServiceControlError> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let length = i32::try_from(bytes.len())
        .map_err(|_| io_error("the console output is too large to decode"))?;
    // SAFETY: the input pointer is valid for length bytes and a zero-length
    // output buffer asks for the required UTF-16 length.
    let needed = unsafe {
        MultiByteToWideChar(
            code_page,
            MB_ERR_INVALID_CHARS,
            bytes.as_ptr(),
            length,
            null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return Err(io_error(format!(
            "the console output is not valid for code page {code_page}"
        )));
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: the input is unchanged and the output buffer has exactly the
    // requested length.
    let written = unsafe {
        MultiByteToWideChar(
            code_page,
            MB_ERR_INVALID_CHARS,
            bytes.as_ptr(),
            length,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return Err(io_error(format!(
            "the console output is not valid for code page {code_page}"
        )));
    }
    String::from_utf16(&wide[..written as usize])
        .map_err(|error| io_error(format!("the console output is not valid UTF-16: {error}")))
}

/// Computes the SHA-256 and size of a regular file through Windows CNG.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a missing, non-regular or reparse
/// file, or when a CNG call fails.
pub fn sha256_file_hex(path: &Path) -> Result<(String, u64), ServiceControlError> {
    require_regular_file_path(path, "file")?;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    let size = metadata.len();
    let mut file = StdFile::open(path)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", path.display())))?;
    let digest = sha256_reader(&mut file, &path.display().to_string())?;
    Ok((digest, size))
}

struct HandleReader(HANDLE);

impl Read for HandleReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut read = 0u32;
        // SAFETY: the handle is open and the buffer is valid for its length.
        let ok = unsafe {
            ReadFile(
                self.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }
}

fn sha256_handle(handle: HANDLE, label: &str) -> Result<String, ServiceControlError> {
    let mut reader = HandleReader(handle);
    sha256_reader(&mut reader, label)
}

fn sha256_reader<R: Read>(reader: &mut R, label: &str) -> Result<String, ServiceControlError> {
    let mut algorithm: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: the algorithm name is a static NUL-terminated wide string and the
    // out-handle is valid. The handle is closed by the guard below.
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, null(), 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptOpenAlgorithmProvider failed with status {status}"
        )));
    }
    let algorithm = AlgorithmGuard(algorithm);

    let mut object_length = 0u32;
    let mut returned = 0u32;
    // SAFETY: the property name is a static wide string, the output buffer is
    // one u32 and the result pointer is valid.
    let status = unsafe {
        BCryptGetProperty(
            algorithm.0,
            BCRYPT_OBJECT_LENGTH,
            (&mut object_length as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut returned,
            0,
        )
    };
    if status < 0 || object_length == 0 {
        return Err(io_error(format!(
            "BCryptGetProperty failed with status {status}"
        )));
    }

    let mut object = vec![0u8; object_length as usize];
    let mut hash: BCRYPT_HASH_HANDLE = null_mut();
    // SAFETY: the algorithm handle is open, the object buffer has exactly the
    // requested length, and the out-handle is valid.
    let status = unsafe {
        BCryptCreateHash(
            algorithm.0,
            &mut hash,
            object.as_mut_ptr(),
            object_length,
            null(),
            0,
            0,
        )
    };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptCreateHash failed with status {status}"
        )));
    }
    let hash = HashGuard(hash);

    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| io_error(format!("{label} cannot be read: {error}")))?;
        if read == 0 {
            break;
        }
        // SAFETY: the hash handle is open and the buffer prefix holds read
        // bytes.
        let status = unsafe { BCryptHashData(hash.0, buffer[..read].as_ptr(), read as u32, 0) };
        if status < 0 {
            return Err(io_error(format!(
                "BCryptHashData failed with status {status}"
            )));
        }
    }

    let mut digest = [0u8; 32];
    // SAFETY: the hash handle is open and the output buffer is 32 bytes.
    let status = unsafe { BCryptFinishHash(hash.0, digest.as_mut_ptr(), digest.len() as u32, 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptFinishHash failed with status {status}"
        )));
    }
    Ok(hex_lower(&digest))
}

/// Computes the SHA-256 of an in-memory byte slice through Windows CNG.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when a CNG call fails or the input is too
/// large for a single BCryptHash call.
pub fn sha256_bytes_hex(bytes: &[u8]) -> Result<(String, u64), ServiceControlError> {
    let length =
        u32::try_from(bytes.len()).map_err(|_| io_error("the SHA-256 input is too large"))?;
    let mut algorithm: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: the algorithm name is a static NUL-terminated wide string and the
    // out-handle is valid. The handle is closed by the guard below.
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, null(), 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptOpenAlgorithmProvider failed with status {status}"
        )));
    }
    let algorithm = AlgorithmGuard(algorithm);
    let mut digest = [0u8; 32];
    // SAFETY: the algorithm handle is open, the input buffer holds length
    // bytes and the output buffer is 32 bytes.
    let status = unsafe {
        BCryptHash(
            algorithm.0,
            null(),
            0,
            bytes.as_ptr(),
            length,
            digest.as_mut_ptr(),
            digest.len() as u32,
        )
    };
    if status < 0 {
        return Err(io_error(format!("BCryptHash failed with status {status}")));
    }
    Ok((hex_lower(&digest), u64::from(length)))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}

struct AlgorithmGuard(BCRYPT_ALG_HANDLE);

impl Drop for AlgorithmGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the algorithm handle and closes it once.
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct HashGuard(BCRYPT_HASH_HANDLE);

impl Drop for HashGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the hash handle and destroys it once.
            unsafe {
                BCryptDestroyHash(self.0);
            }
        }
    }
}

/// Runs the loader self-test against the installed files.
pub trait WindivertSelfTest {
    /// Fails closed when the installed package cannot be used.
    ///
    /// # Errors
    ///
    /// Any loader, ABI or driver-version error is fatal to the install.
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError>;
}

/// Production self-test: loads the installed DLL and checks the driver
/// version resource, without starting the driver.
///
/// The loopback packet self-test is owned by Task 6/9 and is intentionally not
/// part of this check. When it lands, it must run here after
/// [crate::windivert_loader::load_from_install_root] and before the install
/// record is published, so a failed loopback still rolls the files back.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoaderWindivertSelfTest;

impl WindivertSelfTest for LoaderWindivertSelfTest {
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        crate::windivert_loader::load_from_install_root(install_root)
            .map(|_| ())
            .map_err(|error| {
                io_error(format!(
                    "the installed WinDivert loader self-test failed: {error}"
                ))
            })
    }
}

/// Inputs of one WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallOptions {
    /// Caller-supplied .zip archive or extracted package directory.
    pub package: PathBuf,
    /// Existing install root that receives the five package files.
    pub install_root: PathBuf,
    /// Existing data root that receives the WinDivert record.
    pub data_root: PathBuf,
}

/// One file entry in the WinDivert install record.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WindivertFileRecord {
    /// Flat file name inside the install root.
    pub name: String,
    /// Lowercase SHA-256 of the installed bytes.
    pub sha256: String,
    /// Installed size in bytes.
    pub size: u64,
}

/// Persisted proof of the files this installer copied.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WindivertInstallRecord {
    /// Record schema version.
    pub schema_version: u32,
    /// Product name; always WinDivert.
    pub product: String,
    /// Pinned package version.
    pub version: String,
    /// zip or directory.
    pub package_kind: String,
    /// Verified archive SHA-256; None for a directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for a directory.
    pub package_size: Option<u64>,
    /// SYS publisher thumbprint observed before installation.
    pub publisher_thumbprint: String,
    /// Exactly the files this installer owns.
    pub files: Vec<WindivertFileRecord>,
}

/// Result of a successful WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallReport {
    /// Recorded files in install order.
    pub files: Vec<WindivertFileRecord>,
    /// Package form that was accepted.
    pub package_kind: WindivertPackageKind,
    /// Verified archive SHA-256; None for a directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for a directory.
    pub package_size: Option<u64>,
}

/// Result of a WinDivert uninstall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallReport {
    /// Recorded files removed by this call.
    pub removed: Vec<String>,
    /// Files left in place because they are foreign or modified.
    pub preserved: Vec<String>,
}

/// Installs a verified package into an existing install root.
pub struct WindivertInstaller<'a> {
    verifier: &'a dyn WindivertPackageVerifier,
    self_test: &'a dyn WindivertSelfTest,
    anchor: WindivertTrustAnchor,
}

impl<'a> WindivertInstaller<'a> {
    /// Creates an installer from an injected verifier, self-test and anchor.
    #[must_use]
    pub fn new(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
        anchor: WindivertTrustAnchor,
    ) -> Self {
        Self {
            verifier,
            self_test,
            anchor,
        }
    }

    /// Creates an installer with the pinned repository anchor.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] when the embedded anchor cannot be
    /// parsed or validated.
    pub fn with_pinned_anchor(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
    ) -> Result<Self, ServiceControlError> {
        Ok(Self::new(
            verifier,
            self_test,
            pinned_windivert_trust_anchor()?,
        ))
    }

    /// Verifies the package, copies exactly the owned files, self-tests the
    /// result and publishes the WinDivert record.
    ///
    /// Verification and all destination preflight checks happen before the
    /// first write. Any later failure removes only files created by this call.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for a rejected package, a missing or
    /// foreign destination, a failed copy or self-test, or a record failure.
    pub fn install(
        &self,
        options: &WindivertInstallOptions,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_with_hook(options, |_| Ok(()))
    }

    /// Installs an already verified immutable package.
    ///
    /// Production uses this after [crate::installer::InstallerHost::prepare_windivert] verified
    /// the package before any final root or service write.
    ///
    /// # Errors
    ///
    /// Forwards the artifact-install errors.
    pub fn install_verified(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_verified_with_hook(options, verified, |_| Ok(()))
    }

    fn install_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        validate_windivert_anchor(&self.anchor)?;
        validate_local_filesystem_path(&options.package, "the WinDivert package")?;
        let verified = self.verifier.verify(&options.package, &self.anchor)?;
        self.install_verified_with_hook(options, verified, after_copy)
    }

    fn install_verified_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(format!(
                "{} must be a .zip archive with a verified SHA-256; extracted directories are diagnostic-only",
                options.package.display()
            )));
        }
        self.validate_verified(&verified)?;

        if !is_plain_directory(&options.install_root)? {
            return Err(io_error(format!(
                "the install root {} must be an existing plain directory",
                options.install_root.display()
            )));
        }
        if !is_plain_directory(&options.data_root)? {
            return Err(io_error(format!(
                "the data root {} must be an existing plain directory",
                options.data_root.display()
            )));
        }

        let record_path = options.data_root.join(WINDIVERT_RECORD_FILE);
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let destination = options.install_root.join(name);
            match std::fs::symlink_metadata(&destination) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(io_error(format!(
                        "{} cannot be inspected: {error}",
                        destination.display()
                    )))
                }
                Ok(_) => {
                    return Err(io_error(format!(
                        "{} already exists; refusing to overwrite it",
                        destination.display()
                    )))
                }
            }
        }
        match std::fs::symlink_metadata(&record_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(io_error(format!(
                    "{} cannot be inspected: {error}",
                    record_path.display()
                )))
            }
            Ok(_) => {
                return Err(io_error(format!(
                    "{} already exists; refusing to overwrite it",
                    record_path.display()
                )))
            }
        }

        let files = ordered_verified_files(&verified, &self.anchor)?;
        let record = WindivertInstallRecord {
            schema_version: WINDIVERT_RECORD_SCHEMA_VERSION,
            product: self.anchor.product.clone(),
            version: self.anchor.version.clone(),
            package_kind: verified.kind.as_str().to_owned(),
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
            publisher_thumbprint: verified.publisher_thumbprint.clone(),
            files: files
                .iter()
                .map(|file| WindivertFileRecord {
                    name: file.name.clone(),
                    sha256: file.sha256.clone(),
                    size: file.size,
                })
                .collect(),
        };

        let mut created: Vec<PathBuf> = Vec::new();
        let result = (|| -> Result<(), ServiceControlError> {
            for file in &files {
                let destination = options.install_root.join(&file.name);
                copy_file_new(&file.path, &destination)?;
                created.push(destination);
            }
            after_copy(&options.install_root)?;
            // The bytes that landed in the install root must match the pinned
            // package before the loader self-test maps the DLL. A mismatch
            // rolls back without ever loading the image.
            verify_installed_files(&options.install_root, &files)?;
            self.self_test.check(&options.install_root)?;
            match write_windivert_record_owned(&record_path, &record, |_, _| None) {
                Ok(()) => Ok(()),
                Err(failure) => {
                    let residue = failure.ownership.cleanup_created();
                    Err(with_record_residue(failure.error, &residue))
                }
            }
        })();

        if let Err(error) = result {
            for path in created.iter().rev() {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }

        Ok(WindivertInstallReport {
            files: record.files,
            package_kind: verified.kind,
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
        })
    }

    fn validate_verified(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(
                "the WinDivert installer accepts only a .zip archive with a verified SHA-256",
            ));
        }
        if verified
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&self.anchor.package_sha256))
            || verified.package_size != Some(self.anchor.package_size)
        {
            return Err(io_error(
                "the verified archive does not match the pinned SHA-256 or size",
            ));
        }
        if !verified
            .publisher_thumbprint
            .eq_ignore_ascii_case(&self.anchor.x64.publisher_thumbprint)
        {
            return Err(io_error(
                "the verified package publisher does not match the pinned thumbprint",
            ));
        }
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let matches = verified
                .files
                .iter()
                .filter(|file| file.name.eq_ignore_ascii_case(name))
                .count();
            if matches != 1 {
                return Err(io_error(format!(
                    "the verified package must contain exactly one {name}, found {matches}"
                )));
            }
        }
        if verified.files.len() != WINDIVERT_INSTALL_ROOT_FILE_NAMES.len() {
            return Err(io_error(
                "the verified package contains files this installer does not own",
            ));
        }
        if !is_plain_directory(&verified.root)? {
            return Err(io_error(
                "the verified package root must be a plain directory",
            ));
        }
        if !is_plain_directory(&verified.documents_root)? {
            return Err(io_error(
                "the verified document root must be a plain directory",
            ));
        }
        let canonical_root = std::fs::canonicalize(&verified.root).map_err(|error| {
            io_error(format!(
                "the verified package root {} cannot be resolved: {error}",
                verified.root.display()
            ))
        })?;
        let canonical_documents =
            std::fs::canonicalize(&verified.documents_root).map_err(|error| {
                io_error(format!(
                    "the verified document root {} cannot be resolved: {error}",
                    verified.documents_root.display()
                ))
            })?;
        for file in &verified.files {
            require_regular_file_path(&file.path, "verified package file")?;
            let canonical = std::fs::canonicalize(&file.path).map_err(|error| {
                io_error(format!(
                    "{} cannot be resolved: {error}",
                    file.path.display()
                ))
            })?;
            let binary = file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name)
                || file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name);
            let document = file.name.eq_ignore_ascii_case(&self.anchor.notice_file)
                || file
                    .name
                    .eq_ignore_ascii_case(&self.anchor.source_offer_file);
            let allowed_root = if document {
                &canonical_documents
            } else {
                &canonical_root
            };
            if !canonical.starts_with(allowed_root) {
                return Err(io_error(format!(
                    "{} resolves outside its verified staging root",
                    file.path.display()
                )));
            }
            if binary && !canonical.starts_with(&canonical_root) {
                return Err(io_error(format!(
                    "{} must come from the verified package root",
                    file.path.display()
                )));
            }
            let (sha256, size) = sha256_file_hex(&file.path)?;
            if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
                return Err(io_error(format!(
                    "{} does not match the verified SHA-256 or size",
                    file.path.display()
                )));
            }
            if file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name) {
                if !sha256.eq_ignore_ascii_case(&self.anchor.x64.dll_sha256)
                    || size != self.anchor.x64.dll_size
                {
                    return Err(io_error(
                        "the DLL does not match the pinned SHA-256 or size",
                    ));
                }
            } else if file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.x64.sys_sha256)
                    || size != self.anchor.x64.sys_size)
            {
                return Err(io_error(
                    "the SYS does not match the pinned SHA-256 or size",
                ));
            } else if file.name.eq_ignore_ascii_case(&self.anchor.license_file)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.license_sha256)
                    || size != self.anchor.license_size)
            {
                return Err(io_error(
                    "the LICENSE does not match the pinned SHA-256 or size",
                ));
            }
        }
        self.validate_document_contents(verified)?;
        reject_unexpected_binaries(&verified.root, &self.anchor)?;
        Ok(())
    }

    fn validate_document_contents(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        let license = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(&self.anchor.license_file))
            .ok_or_else(|| io_error("the verified package is missing the LGPL license"))?;
        let text = std::fs::read_to_string(&license.path).map_err(|error| {
            io_error(format!(
                "the LGPL license {} cannot be read: {error}",
                license.path.display()
            ))
        })?;
        let lower = text.to_ascii_lowercase();
        if !lower.contains("lesser general public license") && !lower.contains("lgpl") {
            return Err(io_error(format!(
                "{} does not contain an LGPL marker",
                license.path.display()
            )));
        }

        for (name, expected) in [
            (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT),
            (WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SOURCE_OFFER_TEXT),
        ] {
            let file = verified
                .files
                .iter()
                .find(|file| file.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| io_error(format!("the verified package is missing {name}")))?;
            let actual = std::fs::read(&file.path).map_err(|error| {
                io_error(format!("{} cannot be read: {error}", file.path.display()))
            })?;
            if actual != expected.as_bytes() {
                return Err(io_error(format!(
                    "{} does not match the authored LGPL document",
                    file.path.display()
                )));
            }
        }
        Ok(())
    }
}

fn ordered_verified_files<'a>(
    verified: &'a VerifiedWindivertPackage,
    anchor: &WindivertTrustAnchor,
) -> Result<Vec<&'a VerifiedWindivertFile>, ServiceControlError> {
    let mut ordered = Vec::with_capacity(WINDIVERT_INSTALL_ROOT_FILE_NAMES.len());
    for expected in [
        &anchor.x64.dll_name,
        &anchor.x64.sys_name,
        &anchor.license_file,
        &anchor.notice_file,
        &anchor.source_offer_file,
    ] {
        let file = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(expected))
            .ok_or_else(|| io_error(format!("the verified package is missing {expected:?}")))?;
        ordered.push(file);
    }
    Ok(ordered)
}

fn verify_installed_files(
    install_root: &Path,
    files: &[&VerifiedWindivertFile],
) -> Result<(), ServiceControlError> {
    for file in files {
        let destination = install_root.join(&file.name);
        let (sha256, size) = sha256_file_hex(&destination)?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
            return Err(io_error(format!(
                "{} does not match the verified package after copying",
                destination.display()
            )));
        }
    }
    Ok(())
}

fn copy_file_new(source: &Path, destination: &Path) -> Result<(), ServiceControlError> {
    require_regular_file_path(source, "package file")?;
    let mut input = StdFile::open(source)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", source.display())))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            io_error(format!(
                "{} cannot be created: {error}",
                destination.display()
            ))
        })?;
    let copied = std::io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
    if let Err(error) = copied {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(io_error(format!(
            "{} cannot be copied to {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}

/// Reads and validates the WinDivert install record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the file is missing,
/// malformed, larger than [WINDIVERT_RECORD_MAX_BYTES] or names files this
/// installer could not have created.
pub fn read_windivert_record(path: &Path) -> Result<WindivertInstallRecord, ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(record_error(format!(
            "{} must be a regular file without reparse points",
            path.display()
        )));
    }
    if metadata.len() > WINDIVERT_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {WINDIVERT_RECORD_MAX_BYTES} bytes",
            path.display()
        )));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    let record: WindivertInstallRecord = serde_json::from_slice(&bytes).map_err(|error| {
        record_error(format!(
            "{} is not a valid WinDivert install record: {error}",
            path.display()
        ))
    })?;
    validate_windivert_record(&record)?;
    Ok(record)
}

fn validate_windivert_record(record: &WindivertInstallRecord) -> Result<(), ServiceControlError> {
    if record.schema_version != WINDIVERT_RECORD_SCHEMA_VERSION {
        return Err(record_error(format!(
            "unsupported WinDivert record schema {}",
            record.schema_version
        )));
    }
    if record.product != "WinDivert" {
        return Err(record_error(
            "the WinDivert record names a different product",
        ));
    }
    if !valid_version(&record.version, 3) {
        return Err(record_error("the WinDivert record version is invalid"));
    }
    if record.package_kind != "zip" {
        return Err(record_error(
            "the WinDivert record must describe a verified zip archive",
        ));
    }
    if record
        .package_sha256
        .as_deref()
        .is_none_or(|hash| !is_sha256_hex(hash))
        || record.package_size.is_none_or(|size| size == 0)
    {
        return Err(record_error(
            "the WinDivert record archive digest is invalid",
        ));
    }
    if !is_thumbprint_hex(&record.publisher_thumbprint) {
        return Err(record_error(
            "the WinDivert record publisher thumbprint is invalid",
        ));
    }
    if record.files.len() != WINDIVERT_INSTALL_ROOT_FILE_NAMES.len() {
        return Err(record_error(
            "the WinDivert record does not list exactly the owned files",
        ));
    }
    for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
        let matches = record
            .files
            .iter()
            .filter(|file| file.name.eq_ignore_ascii_case(name))
            .count();
        if matches != 1 {
            return Err(record_error(format!(
                "the WinDivert record must contain exactly one {name}, found {matches}"
            )));
        }
    }
    for file in &record.files {
        if !is_flat_name(&file.name) || !is_sha256_hex(&file.sha256) || file.size == 0 {
            return Err(record_error(format!(
                "the WinDivert record entry {:?} is invalid",
                file.name
            )));
        }
    }
    Ok(())
}

/// Which paths a windivert.json publication attempt created.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertRecordOwnership {
    /// Destination record path.
    pub path: PathBuf,
    /// Temporary file used for publication.
    pub temporary: PathBuf,
    /// The destination was created by this attempt.
    pub published: bool,
    /// The temporary file was created by this attempt.
    pub temporary_created: bool,
}

impl WindivertRecordOwnership {
    /// Removes every path this attempt created and returns what remains.
    ///
    /// A foreign path is never claimed: only flags set by this attempt are
    /// touched. A path that cannot be removed is reported as residue so the
    /// caller can surface a retryable partial publication.
    #[must_use]
    pub fn cleanup_created(&self) -> Vec<PathBuf> {
        let mut residue = Vec::new();
        if self.published {
            remove_owned_record_path(&self.path, &mut residue);
        }
        if self.temporary_created {
            remove_owned_record_path(&self.temporary, &mut residue);
        }
        residue
    }
}

fn remove_owned_record_path(path: &Path, residue: &mut Vec<PathBuf>) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => residue.push(path.to_path_buf()),
    }
}

/// A publication failure together with this attempt's ownership state.
#[derive(Debug)]
pub struct WindivertRecordWriteFailure {
    /// The original publication error.
    pub error: ServiceControlError,
    /// Paths this attempt created and may clean up.
    pub ownership: WindivertRecordOwnership,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordWritePoint {
    AfterPublish,
    BeforeReadback,
}

/// Injects a blocking handle at a publication point in debug tests.
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RecordWriteFault {
    /// Block removal of the temporary after the destination is published.
    AfterPublish,
    /// Block read-back of the published record.
    BeforeReadback,
}

fn record_write_failure(
    error: ServiceControlError,
    ownership: WindivertRecordOwnership,
) -> WindivertRecordWriteFailure {
    WindivertRecordWriteFailure { error, ownership }
}

fn with_record_residue(error: ServiceControlError, residue: &[PathBuf]) -> ServiceControlError {
    if residue.is_empty() {
        return error;
    }
    let list = residue
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    ServiceControlError::Io(format!("{error}; unremoved residue: {list}"))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_windivert_record_with_fault(
    path: &Path,
    record: &WindivertInstallRecord,
    fault: RecordWriteFault,
) -> Result<(), WindivertRecordWriteFailure> {
    write_windivert_record_owned(path, record, |point, target| {
        let inject = matches!(
            (fault, point),
            (
                RecordWriteFault::AfterPublish,
                RecordWritePoint::AfterPublish
            ) | (
                RecordWriteFault::BeforeReadback,
                RecordWritePoint::BeforeReadback
            )
        );
        if inject {
            std::fs::OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(target)
                .ok()
        } else {
            None
        }
    })
}

fn write_windivert_record_owned<F>(
    path: &Path,
    record: &WindivertInstallRecord,
    mut fault: F,
) -> Result<(), WindivertRecordWriteFailure>
where
    F: FnMut(RecordWritePoint, &Path) -> Option<StdFile>,
{
    let temporary = path.with_file_name(format!("{WINDIVERT_RECORD_FILE}.tmp"));
    let mut ownership = WindivertRecordOwnership {
        path: path.to_path_buf(),
        temporary: temporary.clone(),
        published: false,
        temporary_created: false,
    };
    let bytes = serde_json::to_vec_pretty(record).map_err(|error| {
        record_write_failure(
            io_error(format!(
                "the WinDivert record cannot be serialized: {error}"
            )),
            ownership.clone(),
        )
    })?;
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
    {
        Ok(file) => {
            ownership.temporary_created = true;
            file
        }
        Err(error) => {
            return Err(record_write_failure(
                io_error(format!(
                    "{} cannot be created: {error}",
                    temporary.display()
                )),
                ownership,
            ))
        }
    };
    let written = std::io::Write::write_all(&mut file, &bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be written: {error}",
                temporary.display()
            )),
            ownership,
        ));
    }
    if let Err(error) = std::fs::hard_link(&temporary, path) {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be published without overwriting it: {error}",
                path.display()
            )),
            ownership,
        ));
    }
    ownership.published = true;
    let mut held = Vec::new();
    if let Some(handle) = fault(RecordWritePoint::AfterPublish, &temporary) {
        held.push(handle);
    }
    if let Err(error) = std::fs::remove_file(&temporary) {
        return Err(record_write_failure(
            io_error(format!(
                "{} cannot be removed after publication: {error}",
                temporary.display()
            )),
            ownership,
        ));
    }
    ownership.temporary_created = false;
    if let Some(handle) = fault(RecordWritePoint::BeforeReadback, path) {
        held.push(handle);
    }
    let readback = read_windivert_record(path);
    drop(held);
    match readback {
        Ok(actual) if actual == *record => Ok(()),
        Ok(_) => Err(record_write_failure(
            io_error("windivert.json read-back differs from the written record"),
            ownership,
        )),
        Err(error) => Err(record_write_failure(
            io_error(format!("windivert.json read-back failed: {error}")),
            ownership,
        )),
    }
}

/// Removes only files named by the WinDivert record whose bytes still match.
///
/// A missing record is a no-op. A foreign or modified file is preserved and
/// reported; it is never overwritten or deleted. The record is removed only
/// after every recorded file has been processed, so a failure stays retryable.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for a malformed record and
/// [ServiceControlError::Io] when an owned file or the record cannot be
/// removed.
/// One file the plan expects to delete, with the identity and checks that
/// apply must revalidate through an open handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRemoval {
    /// Recorded file name below the install root.
    pub name: String,
    /// Volume serial number of the validated object.
    pub volume: u32,
    /// File index of the validated object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the validated bytes.
    pub sha256: String,
    /// Byte length of the validated object.
    pub size: u64,
}

/// Identity of the windivert.json record captured at plan time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRecord {
    /// Volume serial number of the record object.
    pub volume: u32,
    /// File index of the record object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the record bytes read at plan time.
    pub sha256: String,
    /// Byte length of the record.
    pub size: u64,
}

/// Plan of the files a WinDivert uninstall would remove or preserve.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallPlan {
    /// Recorded files whose bytes and pins match, with their identity.
    pub removable: Vec<PlannedRemoval>,
    /// Files left in place because they are foreign or modified. Unreadable recorded
    /// files abort the preflight instead.
    pub preserved: Vec<String>,
    /// Identity of windivert.json when it existed at plan time.
    pub record: Option<PlannedRecord>,
}

/// Returns the anchors this build will uninstall against.
///
/// History is explicit: an old install is only removable when its record's
/// package SHA-256 and version match an entry here. Unknown records are kept.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the current embedded anchor is
/// invalid.
pub fn supported_windivert_anchors() -> Result<Vec<WindivertTrustAnchor>, ServiceControlError> {
    Ok(vec![pinned_windivert_trust_anchor()?])
}

/// Selects the supported anchor for an existing record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the record's package hash
/// or version is not in the supported history. The caller must preserve every
/// recorded file and keep windivert.json.
pub fn anchor_for_windivert_record(
    record: &WindivertInstallRecord,
) -> Result<WindivertTrustAnchor, ServiceControlError> {
    let anchors = supported_windivert_anchors()?;
    for anchor in anchors {
        if record.version == anchor.version
            && record
                .package_sha256
                .as_deref()
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&anchor.package_sha256))
        {
            return Ok(anchor);
        }
    }
    Err(record_error(format!(
        "windivert.json package {} version {} is not in the supported anchor history. No files were deleted and windivert.json was preserved. Manual recovery: keep both roots and windivert.json, re-run the installer version that produced this record, or verify and remove only the recorded files listed in windivert.json, then delete windivert.json and the service/data records manually",
        record.package_sha256.as_deref().unwrap_or("<none>"),
        record.version
    )))
}

/// Plans a production uninstall using the anchor selected from the record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable or unknown
/// record before anything is deleted.
pub fn plan_windivert_uninstall_for_production(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_for_production_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, hook)
}

fn plan_windivert_uninstall_for_production_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    let Some(record_bytes) = record_bytes else {
        let anchor = pinned_windivert_trust_anchor()?;
        return plan_windivert_uninstall_with_bytes(install_root, data_root, &anchor, None, |_| {
            Ok(())
        });
    };
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    let anchor = anchor_for_windivert_record(&record)?;
    hook(&record_path)?;
    plan_windivert_uninstall_with_bytes(
        install_root,
        data_root,
        &anchor,
        Some(record_bytes),
        |_| Ok(()),
    )
}

/// Builds the removal plan without deleting anything.
///
/// This is the preflight used before the service or Event Log is touched. It
/// validates the record, pins and every install-root entry. The record bytes
/// are read once and the same bytes are parsed, hashed and compared with the
/// open handle.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] for an unreadable install root or file.
pub fn plan_windivert_uninstall(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, hook)
}

fn read_record_bytes_if_exists(record_path: &Path) -> Result<Option<Vec<u8>>, ServiceControlError> {
    match std::fs::symlink_metadata(record_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(record_error(format!(
                "{} cannot be inspected: {error}",
                record_path.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(record_error(format!(
                    "{} must be a regular file without reparse points",
                    record_path.display()
                )));
            }
        }
    }
    let bytes = std::fs::read(record_path).map_err(|error| {
        record_error(format!("{} cannot be read: {error}", record_path.display()))
    })?;
    if bytes.len() as u64 > WINDIVERT_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {WINDIVERT_RECORD_MAX_BYTES} bytes",
            record_path.display()
        )));
    }
    Ok(Some(bytes))
}

fn plan_windivert_uninstall_with_bytes<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    record_bytes: Option<Vec<u8>>,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    validate_windivert_anchor(anchor)?;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut plan = WindivertUninstallPlan::default();
    let Some(record_bytes) = record_bytes else {
        collect_unrecorded_entries(install_root, &[], &mut plan.preserved)?;
        plan.preserved.sort_unstable();
        plan.preserved.dedup();
        return Ok(plan);
    };
    hook(&record_path)?;
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    if record.version != anchor.version
        || record
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchor.package_sha256))
    {
        return Err(record_error(
            "windivert.json does not match the supplied trust anchor; recorded files and the record were preserved",
        ));
    }
    match std::fs::symlink_metadata(install_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                install_root.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io_error(format!(
                    "the install root {} must be a plain directory",
                    install_root.display()
                )));
            }
        }
    }
    let (record_sha256, record_size) = sha256_bytes_hex(&record_bytes)?;
    match open_no_follow(
        &record_path,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )? {
        Some(object) => {
            if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            {
                return Err(record_error(format!(
                    "{} is not a plain record file",
                    record_path.display()
                )));
            }
            let observed = sha256_handle(object.handle.0, &record_path.display().to_string())?;
            if !observed.eq_ignore_ascii_case(&record_sha256) || object.size != record_size {
                return Err(record_error(format!(
                    "{} changed while the uninstall plan was built",
                    record_path.display()
                )));
            }
            plan.record = Some(PlannedRecord {
                volume: object.volume,
                file_index: object.index,
                security: object.security,
                sha256: record_sha256,
                size: record_size,
            });
        }
        None => {
            return Err(record_error(format!(
                "{} disappeared while the uninstall plan was built",
                record_path.display()
            )));
        }
    }
    for file in &record.files {
        let path = install_root.join(&file.name);
        let Some(object) = open_no_follow(
            &path,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            plan.preserved.push(file.name.clone());
            continue;
        }
        if let Some((expected_hash, expected_size)) = anchored_file_pin(&file.name, anchor)? {
            if !file.sha256.eq_ignore_ascii_case(&expected_hash) || file.size != expected_size {
                plan.preserved.push(file.name.clone());
                continue;
            }
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || object.size != file.size {
            plan.preserved.push(file.name.clone());
            continue;
        }
        plan.removable.push(PlannedRemoval {
            name: file.name.clone(),
            volume: object.volume,
            file_index: object.index,
            security: object.security,
            sha256,
            size: object.size,
        });
    }
    collect_unrecorded_entries(install_root, &record.files, &mut plan.preserved)?;
    plan.preserved.sort_unstable();
    plan.preserved.dedup();
    Ok(plan)
}

/// Removes recorded files after validating their pins against the embedded
/// anchor.
///
/// # Errors
///
/// Forwards [uninstall_windivert_with_anchor].
pub fn uninstall_windivert(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall_for_production(install_root, data_root)?;
    apply_windivert_plan(install_root, data_root, plan)
}

/// Removes recorded files after validating their pins against an explicit
/// anchor.
///
/// Production callers use [uninstall_windivert] with the embedded anchor.
/// Tests use this entry point to exercise the same validation with synthetic
/// package bytes.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] when a planned removal fails.
pub fn uninstall_windivert_with_anchor(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall(install_root, data_root, anchor)?;
    apply_windivert_plan(install_root, data_root, plan)
}

fn apply_windivert_plan(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    apply_windivert_plan_with_hook(install_root, data_root, plan, |_, _| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn apply_windivert_plan_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    apply_windivert_plan_with_hook(install_root, data_root, plan, hook)
}

fn apply_windivert_plan_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    mut hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    let WindivertUninstallPlan {
        removable,
        preserved,
        record,
    } = plan;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut report = WindivertUninstallReport {
        removed: Vec::new(),
        preserved,
    };
    for planned in removable {
        let path = install_root.join(&planned.name);
        let Some(object) = open_no_follow(
            &path,
            DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            || object.volume != planned.volume
            || object.index != planned.file_index
            || object.size != planned.size
            || object.security != planned.security
        {
            report.preserved.push(planned.name);
            continue;
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&planned.sha256) {
            report.preserved.push(planned.name);
            continue;
        }
        hook(&path, &planned.name)?;
        delete_open_object(&object, &planned.name)?;
        match finish_delete(object, &path) {
            DeleteOutcome::Absent => report.removed.push(planned.name),
            DeleteOutcome::StillPresent => report.preserved.push(planned.name),
        }
    }
    // A preserved foreign payload file keeps windivert.json: it is the
    // ownership evidence a later elevated retry needs, and deleting it would
    // orphan those files. The record is retried once every recorded file is
    // gone.
    if report.preserved.is_empty() {
        if let Some(planned) = record {
            match open_no_follow(
                &record_path,
                DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ,
            )? {
                None => {}
                Some(object) => {
                    if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                        || object.volume != planned.volume
                        || object.index != planned.file_index
                        || object.size != planned.size
                        || object.security != planned.security
                    {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    let sha256 =
                        sha256_handle(object.handle.0, &record_path.display().to_string())?;
                    if !sha256.eq_ignore_ascii_case(&planned.sha256) {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    hook(&record_path, WINDIVERT_RECORD_FILE)?;
                    delete_open_object(&object, WINDIVERT_RECORD_FILE)?;
                    if finish_delete(object, &record_path) == DeleteOutcome::StillPresent {
                        return Err(record_error(format!(
                            "{} is still present after deletion (delete pending); retry the uninstall",
                            record_path.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(report)
}

fn anchored_file_pin(
    name: &str,
    anchor: &WindivertTrustAnchor,
) -> Result<Option<(String, u64)>, ServiceControlError> {
    if name.eq_ignore_ascii_case(&anchor.x64.dll_name) {
        return Ok(Some((
            anchor.x64.dll_sha256.to_ascii_lowercase(),
            anchor.x64.dll_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.x64.sys_name) {
        return Ok(Some((
            anchor.x64.sys_sha256.to_ascii_lowercase(),
            anchor.x64.sys_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.license_file) {
        return Ok(Some((
            anchor.license_sha256.to_ascii_lowercase(),
            anchor.license_size,
        )));
    }
    // The notice and source offer are authored installer documents, not
    // bytes from the archived package. Their authority for an existing record
    // is the hash/size recorded at install time; comparing them with the
    // current embedded text would make every record mismatch after a wording
    // revision and orphan otherwise valid files.
    Ok(None)
}

/// Reaps known stale staging directories under both owned roots.
///
/// The installer calls this before its own data-root checks. Only known
/// staging directories and an owned empty data root are recovered
/// automatically. A non-empty install or data root without `install.json` is
/// preserved and still blocks install/uninstall until explicit manual
/// recovery; unknown entries are never deleted.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for an unreadable or unknown stale stage.
pub fn reap_stale_staging_roots(
    data_root: &Path,
    staging_parent: &Path,
) -> Result<(), ServiceControlError> {
    reap_stale_staging_directories(data_root)?;
    if staging_parent != data_root {
        reap_stale_staging_directories(staging_parent)?;
    }
    // Only the data root is a candidate for removal: the staging parent is an
    // existing base directory such as %ProgramData% and must never be pruned.
    if let Some(canonical) = canonical_plain_root(data_root)? {
        if !canonical.join(INSTALL_RECORD_FILE).exists()
            && std::fs::read_dir(&canonical)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(false)
            && stage_write_acl_is_restricted(&canonical)
            && stage_owner_is_trusted(&canonical)
        {
            // Prune only an empty root that this installer owns: a restricted
            // DACL plus a trusted owner. Foreign empty roots are preserved for
            // the normal data-root checks to report.
            let expected = stage_identity(&canonical);
            let _ = cleanup_empty_directory(&canonical, expected, &mut || {});
        }
    }
    Ok(())
}

/// Resolves a root that may hold stages and rejects every reparse form.
///
/// A missing root is not an error. Canonicalization plus the ancestor reparse
/// check happens before any enumeration, so a junction cannot redirect the
/// reaper into a foreign tree.
/// Rejects UNC, device, verbatim and network-mapped paths before any access.
///
/// Only a drive-letter absolute path on a local drive is accepted. UNC,
/// device and verbatim namespaces are rejected by their original spelling;
/// a drive letter is checked with GetDriveTypeW and a remote drive fails.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a relative, namespaced, non-local or
/// unresolvable drive path.
pub fn validate_local_filesystem_path(
    path: &Path,
    context: &str,
) -> Result<(), ServiceControlError> {
    reject_non_local_namespace(path, context, None)?;
    reject_reparse_components(path)
        .map_err(|error| io_error(format!("{context} {}: {error}", path.display())))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn validate_local_path_with_drive_type_for_test(
    path: &Path,
    drive_type: u32,
) -> Result<(), ServiceControlError> {
    reject_non_local_namespace(path, "the test path", Some(drive_type))?;
    reject_reparse_components(path)
        .map_err(|error| io_error(format!("the test path {}: {error}", path.display())))
}

fn reject_non_local_namespace(
    path: &Path,
    context: &str,
    forced_drive_type: Option<u32>,
) -> Result<(), ServiceControlError> {
    if !path.is_absolute() {
        return Err(io_error(format!(
            "{context} {} must be an absolute path",
            path.display()
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(io_error(format!(
            "{context} {} contains a relative path component; refusing to resolve it",
            path.display()
        )));
    }
    let text = path.as_os_str().to_string_lossy();
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("\\\\?\\unc\\") || lower.starts_with("//?/unc/") {
        return Err(io_error(format!(
            "{context} {} is a verbatim UNC path; only local drive paths are accepted",
            path.display()
        )));
    }
    if lower.starts_with("\\\\.\\") || lower.starts_with("//./") || lower.starts_with("\\??\\") {
        return Err(io_error(format!(
            "{context} {} uses a device namespace; only local drive paths are accepted",
            path.display()
        )));
    }
    if lower.starts_with("\\\\?\\") || lower.starts_with("//?/") {
        let rest = &lower[4..];
        let drive_letter = rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && rest.as_bytes().get(1) == Some(&b':');
        if !drive_letter {
            return Err(io_error(format!(
                "{context} {} uses a verbatim device path; only local drive paths are accepted",
                path.display()
            )));
        }
    } else if text.starts_with("\\\\") || text.starts_with("//") {
        return Err(io_error(format!(
            "{context} {} is a UNC path; only local drive paths are accepted",
            path.display()
        )));
    }
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Err(io_error(format!(
            "{context} {} must start with a local drive letter",
            path.display()
        )));
    };
    let letter = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => {
            return Err(io_error(format!(
                "{context} {} is a UNC path; only local drive paths are accepted",
                path.display()
            )))
        }
        Prefix::Verbatim(..) | Prefix::DeviceNS(..) => {
            return Err(io_error(format!(
                "{context} {} uses a device namespace; only local drive paths are accepted",
                path.display()
            )))
        }
    };
    let drive_type = forced_drive_type.unwrap_or_else(|| {
        let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: the buffer is NUL-terminated and GetDriveTypeW only reads it.
        unsafe { GetDriveTypeW(root.as_ptr()) }
    });
    if drive_type == DRIVE_REMOTE {
        return Err(io_error(format!(
            "{context} {} is on a network mapped drive; only local drives are accepted",
            path.display()
        )));
    }
    if drive_type == DRIVE_UNKNOWN || drive_type == DRIVE_NO_ROOT_DIR {
        return Err(io_error(format!(
            "{context} {} is not on an available local drive",
            path.display()
        )));
    }
    Ok(())
}

fn reject_reparse_components(path: &Path) -> Result<(), ServiceControlError> {
    // A lexical .. can point at a junction that a later canonicalize would
    // resolve before the reparse walk sees it, and a missing component stops
    // the walk early. Reject relative components before any metadata access.
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(io_error(format!(
            "{} contains a relative path component; refusing to resolve it",
            path.display()
        )));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(io_error(format!(
                        "{} is a reparse point; refusing to follow it",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(io_error(format!(
                    "{} cannot be inspected: {error}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn canonical_plain_root(root: &Path) -> Result<Option<PathBuf>, ServiceControlError> {
    reject_non_local_namespace(root, "the staging root", None)?;
    // Walk the original components first: canonicalize resolves a junction
    // ancestor to its target, after which the reparse check would no longer
    // see it.
    reject_reparse_components(root)?;
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                root.display()
            )))
        }
    };
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(format!(
            "{} is not a plain directory; refusing to enumerate staging entries",
            root.display()
        )));
    }
    let canonical = std::fs::canonicalize(root).map_err(|error| {
        io_error(format!(
            "{} cannot be canonicalized: {error}",
            root.display()
        ))
    })?;
    Ok(Some(canonical))
}

fn stage_marker_is_valid(stage: &Path) -> bool {
    let path = stage.join(STAGE_MARKER_FILE);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() > 512
    {
        return false;
    }
    match std::fs::read(&path) {
        Ok(bytes) => bytes.starts_with(STAGE_MARKER_PREFIX.as_bytes()),
        Err(_) => false,
    }
}

fn stage_write_acl_is_restricted(stage: &Path) -> bool {
    match read_path_security(stage) {
        Ok(security) => write_aces_are_trusted(&security.aces).is_ok(),
        Err(_) => false,
    }
}

fn stage_owner_is_trusted(stage: &Path) -> bool {
    match read_path_security(stage) {
        Ok(security) => {
            security.owner_sid == "S-1-5-18"
                || security.owner_sid == "S-1-5-32-544"
                || security.owner_sid == TRUSTED_INSTALLER_SID
        }
        Err(_) => false,
    }
}

struct OpenedObject {
    handle: FileGuard,
    attributes: u32,
    volume: u32,
    index: u64,
    size: u64,
    security: PathSecurity,
}

fn open_no_follow(
    path: &Path,
    access: u32,
    share: u32,
) -> Result<Option<OpenedObject>, ServiceControlError> {
    let wide = wide_path(path);
    // SAFETY: the path is NUL-terminated and the returned handle is owned by
    // the guard below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: GetLastError takes no arguments.
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        return Err(io_error(format!(
            "{} cannot be opened: Win32 error {code}",
            path.display()
        )));
    }
    let guard = FileGuard(handle);
    // SAFETY: the handle is open; the structure is filled by the API.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and the pointer is valid for one structure.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io_error(format!(
            "GetFileInformationByHandle failed for {}",
            path.display()
        )));
    }
    let security = read_handle_security(handle, &path.display().to_string())?;
    Ok(Some(OpenedObject {
        handle: guard,
        attributes: info.dwFileAttributes,
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        security,
    }))
}

fn delete_open_object(object: &OpenedObject, label: &str) -> Result<(), ServiceControlError> {
    let mut info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is open with DELETE access and the structure is valid
    // for the call.
    let ok = unsafe {
        SetFileInformationByHandle(
            object.handle.0,
            FileDispositionInfo,
            (&mut info as *mut FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io_error(format!(
            "{label} cannot be marked for deletion: Win32 error {}",
            {
                // SAFETY: GetLastError takes no arguments.
                unsafe { GetLastError() }
            }
        )));
    }
    Ok(())
}

fn stage_creator_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("adpi-windivert-stage-")?;
    let (pid, counter) = rest.split_once('-')?;
    if pid.is_empty()
        || counter.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || !counter.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    pid.parse().ok()
}

fn stage_creator_is_alive(name: &str) -> bool {
    let Some(pid) = stage_creator_pid(name) else {
        // A name without a parseable creator pid is uncertain, so preserve.
        return true;
    };
    if pid == 0 {
        return true;
    }
    // SAFETY: OpenProcess is called with a documented access mask and pid.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !handle.is_null() {
        // SAFETY: the handle was just opened and is owned by this call.
        let _ = unsafe { CloseHandle(handle) };
        return true;
    }
    // SAFETY: GetLastError takes no arguments.
    let code = unsafe { GetLastError() };
    // An invalid parameter means the pid does not exist. Access denied or any
    // other uncertainty keeps the stage.
    code != ERROR_INVALID_PARAMETER
}

type StageIdentity = (u32, u64);

fn stage_identity(path: &Path) -> Option<StageIdentity> {
    let wide = wide_path(path);
    // SAFETY: the path is NUL-terminated; the handle is closed below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: the zeroed structure is valid for the API to fill.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and the pointer is valid for one structure.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    // SAFETY: the handle was opened by this call.
    let _ = unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StagingCleanupPoint {
    AfterIdentityCheck,
    AfterLockRelease,
}

/// Deletes a stage while holding its root directory handle open.
///
/// The lock file, when present, is marked delete-on-close through its own
/// handle; the root directory is marked through the root handle, so no caller
/// can rename or replace it between validation and deletion. Missing content
/// is treated as already clean. A replacement with a different identity is
/// preserved.
fn cleanup_staging(path: &Path, lock: Option<StdFile>, expected: Option<StageIdentity>) -> bool {
    cleanup_staging_with_hook(path, lock, expected, &mut |_| {})
}

fn cleanup_staging_with_hook<F>(
    path: &Path,
    lock: Option<StdFile>,
    expected: Option<StageIdentity>,
    hook: &mut F,
) -> bool
where
    F: FnMut(StagingCleanupPoint),
{
    let root = match open_no_follow(
        path,
        DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ,
    ) {
        Ok(Some(root)) => root,
        Ok(None) => return true,
        Err(_) => return false,
    };
    if root.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || root.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return false;
    }
    if let Some(expected) = expected {
        if (root.volume, root.index) != expected {
            return false;
        }
    }
    hook(StagingCleanupPoint::AfterIdentityCheck);
    let lock_path = lock.as_ref().map(|_| path.join(STAGE_LOCK_FILE));
    if !delete_tree_children(path, lock_path.as_deref()) {
        return false;
    }
    if let Some(lock) = lock {
        if !delete_std_handle(&lock) {
            return false;
        }
        drop(lock);
    }
    hook(StagingCleanupPoint::AfterLockRelease);
    delete_open_object(&root, &path.display().to_string()).is_ok()
}

/// Deletes an empty root while holding its directory handle open.
///
/// The directory is re-enumerated after the handle is open; any entry present
/// at that point aborts the deletion so a late file is never removed.
fn cleanup_empty_directory<F>(path: &Path, expected: Option<StageIdentity>, hook: &mut F) -> bool
where
    F: FnMut(),
{
    let root = match open_no_follow(
        path,
        DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ,
    ) {
        Ok(Some(root)) => root,
        Ok(None) => return true,
        Err(_) => return false,
    };
    if root.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || root.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return false;
    }
    if let Some(expected) = expected {
        if (root.volume, root.index) != expected {
            return false;
        }
    }
    hook();
    let mut entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    if entries.next().is_some() {
        return false;
    }
    delete_open_object(&root, &path.display().to_string()).is_ok()
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn cleanup_empty_directory_for_test<F>(
    path: &Path,
    expected: Option<(u32, u64)>,
    mut hook: F,
) -> bool
where
    F: FnMut(),
{
    cleanup_empty_directory(path, expected, &mut hook)
}

fn delete_tree_children(path: &Path, lock_path: Option<&Path>) -> bool {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let child = entry.path();
        if lock_path.is_some_and(|lock| lock == child) {
            continue;
        }
        if !delete_object_tree(&child) {
            return false;
        }
    }
    true
}

fn delete_object_tree(path: &Path) -> bool {
    let object = match open_no_follow(
        path,
        DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ,
    ) {
        Ok(Some(object)) => object,
        Ok(None) => return true,
        Err(_) => return false,
    };
    if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        && !delete_tree_children(path, None)
    {
        return false;
    }
    delete_open_object(&object, &path.display().to_string()).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteOutcome {
    Absent,
    StillPresent,
}

/// Closes the delete handle and checks that the directory entry is really gone.
///
/// A delete-on-close disposition is only pending while another handle keeps
/// the object open; callers must not report such an object removed or delete
/// its ownership records.
fn finish_delete(object: OpenedObject, path: &Path) -> DeleteOutcome {
    drop(object);
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DeleteOutcome::Absent,
        Err(_) => DeleteOutcome::StillPresent,
        Ok(_) => DeleteOutcome::StillPresent,
    }
}

fn delete_std_handle(file: &StdFile) -> bool {
    let mut info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is open with DELETE access and the structure is valid.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            FileDispositionInfo,
            (&mut info as *mut FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    ok != 0
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn cleanup_staging_with_hook_for_test<F>(
    path: &Path,
    lock: Option<StdFile>,
    expected: Option<(u32, u64)>,
    mut hook: F,
) -> bool
where
    F: FnMut(u8),
{
    let mut translate = |point: StagingCleanupPoint| {
        hook(match point {
            StagingCleanupPoint::AfterIdentityCheck => 1,
            StagingCleanupPoint::AfterLockRelease => 2,
        })
    };
    cleanup_staging_with_hook(path, lock, expected, &mut translate)
}

/// Deletes a stage only when its owner, DACL, lock state, layout and object
/// identity are all still the ones validated by the caller.
fn remove_stage_if_unchanged(stage: &Path, expected: Option<StageIdentity>, name: &str) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let metadata = match std::fs::symlink_metadata(stage) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }
    if !stage_is_owned(stage) || stage_is_active(stage) {
        return false;
    }
    if !stage_marker_is_valid(stage) && stage_creator_is_alive(name) {
        return false;
    }
    if validate_stage_layout(stage).is_err() {
        return false;
    }
    // Revalidate the object identity immediately before deletion so a
    // replacement created at the same path is never removed.
    let Some(final_metadata) = std::fs::symlink_metadata(stage).ok() else {
        return false;
    };
    if !final_metadata.is_dir()
        || final_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return false;
    }
    if stage_identity(stage) != Some(expected) {
        return false;
    }
    cleanup_staging(stage, None, Some(expected))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stage_creator_is_alive_for_test(name: &str) -> bool {
    stage_creator_is_alive(name)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stage_identity_for_test(path: &Path) -> Option<(u32, u64)> {
    stage_identity(path)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn remove_stage_if_identity_for_test(path: &Path, identity: (u32, u64), name: &str) -> bool {
    remove_stage_if_unchanged(path, Some(identity), name)
}

fn stage_is_owned(stage: &Path) -> bool {
    stage_is_owned_with_policy(stage, !cfg!(debug_assertions))
}

fn stage_is_owned_with_policy(stage: &Path, production: bool) -> bool {
    let marker = stage_marker_is_valid(stage);
    let acl = stage_write_acl_is_restricted(stage);
    let trusted_owner = stage_owner_is_trusted(stage);
    if marker {
        if acl && trusted_owner {
            return true;
        }
        // Non-elevated test trees have a current-user owner and an inherited
        // DACL. Production never takes this branch: a forged marker on a
        // user-owned directory is not ours.
        return !production;
    }
    acl && trusted_owner
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stage_ownership_for_test(stage: &Path, production: bool) -> bool {
    stage_is_owned_with_policy(stage, production)
}

fn stage_is_active(stage: &Path) -> bool {
    let lock = stage.join(STAGE_LOCK_FILE);
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&lock)
    {
        Ok(file) => {
            drop(file);
            false
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        // A sharing violation (or any other open failure) means a live holder
        // may own this stage; never delete it then.
        Err(_) => true,
    }
}

fn is_stage_anchor_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".adpi-windivert-anchor-") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".json") else {
        return false;
    };
    if rest.is_empty()
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        return false;
    }
    let mut parts = rest.split('-');
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty())
}

fn require_plain_entry(path: &Path, directory: bool) -> Result<(), ServiceControlError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(format!(
            "{} is a reparse point; refusing to delete staging content",
            path.display()
        )));
    }
    if directory {
        if !metadata.is_dir() {
            return Err(io_error(format!(
                "{} must be a plain directory",
                path.display()
            )));
        }
    } else if !metadata.is_file() {
        return Err(io_error(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    Ok(())
}

fn validate_plain_tree(root: &Path, depth: u32) -> Result<(), ServiceControlError> {
    if depth > 32 {
        return Err(io_error(format!(
            "{} exceeds the staging directory depth cap",
            root.display()
        )));
    }
    let entries = std::fs::read_dir(root)
        .map_err(|error| io_error(format!("{} cannot be listed: {error}", root.display())))?;
    let mut count = 0usize;
    for entry in entries {
        count += 1;
        if count > 10_000 {
            return Err(io_error(format!(
                "{} exceeds the staging entry cap",
                root.display()
            )));
        }
        let entry = entry
            .map_err(|error| io_error(format!("{} cannot be listed: {error}", root.display())))?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            io_error(format!("{} cannot be inspected: {error}", path.display()))
        })?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io_error(format!(
                "{} is a reparse point; refusing to delete staging content",
                path.display()
            )));
        }
        if metadata.is_dir() {
            validate_plain_tree(&path, depth + 1)?;
        } else if !metadata.is_file() {
            return Err(io_error(format!(
                "{} is not a regular file or directory",
                path.display()
            )));
        }
    }
    Ok(())
}

fn validate_stage_layout(stage: &Path) -> Result<(), ServiceControlError> {
    let entries = std::fs::read_dir(stage)
        .map_err(|error| io_error(format!("{} cannot be listed: {error}", stage.display())))?;
    let mut install_root = None;
    let mut package = None;
    for entry in entries {
        let entry = entry
            .map_err(|error| io_error(format!("{} cannot be listed: {error}", stage.display())))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(io_error(format!(
                "stale WinDivert staging {} contains a non-Unicode entry",
                stage.display()
            )));
        };
        let path = entry.path();
        match name.as_str() {
            "package" => {
                require_plain_entry(&path, true)?;
                package = Some(path);
            }
            "install-root" => {
                require_plain_entry(&path, true)?;
                install_root = Some(path);
            }
            "package.zip" => require_plain_entry(&path, false)?,
            STAGE_MARKER_FILE | STAGE_LOCK_FILE => require_plain_entry(&path, false)?,
            _ if is_stage_anchor_name(&name) => require_plain_entry(&path, false)?,
            _ if name.starts_with("adpi-windivert-verify-") => {
                require_plain_entry(&path, true)?;
                validate_plain_tree(&path, 1)?;
            }
            _ => {
                return Err(io_error(format!(
                "stale WinDivert staging {} contains unknown entry {name:?}; refusing to delete it",
                stage.display()
            )))
            }
        }
    }
    if let Some(package) = package {
        validate_plain_tree(&package, 1)?;
    }
    if let Some(install_root) = install_root {
        let mut names = Vec::new();
        let entries = std::fs::read_dir(&install_root).map_err(|error| {
            io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                io_error(format!(
                    "{} cannot be listed: {error}",
                    install_root.display()
                ))
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(io_error(format!(
                    "stale WinDivert install root {} contains a non-Unicode entry",
                    install_root.display()
                )));
            };
            require_plain_entry(&entry.path(), false)?;
            names.push(name);
        }
        let allowed = [WINDIVERT_NOTICE_FILE, WINDIVERT_SOURCE_OFFER_FILE];
        if names.iter().any(|name| !allowed.contains(&name.as_str())) {
            return Err(io_error(format!(
                "stale WinDivert install root {} contains an unknown entry; refusing to delete it",
                install_root.display()
            )));
        }
    }
    Ok(())
}

/// Reaps known stale staging directories directly under the given root.
///
/// The root is canonicalized and reparse-checked first. A candidate is deleted
/// only when it carries this installer's ownership marker or a trusted
/// protected DACL, its complete recursive layout is known, and no live lock
/// holder exists. Foreign or active candidates are preserved.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a reparse root, an unreadable owned
/// stage or an unknown owned-stage entry.
pub fn reap_stale_staging_directories(root: &Path) -> Result<(), ServiceControlError> {
    let Some(root) = canonical_plain_root(root)? else {
        return Ok(());
    };
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be listed: {error}",
                root.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry
            .map_err(|error| io_error(format!("{} cannot be listed: {error}", root.display())))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("adpi-windivert-stage-") {
            // A top-level verifier temp may belong to a running verification.
            continue;
        }
        let metadata = match std::fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // A foreign file or junction that merely shares the prefix is
            // preserved; it must never abort the remaining candidates.
            continue;
        }
        let identity = stage_identity(&entry.path());
        if !remove_stage_if_unchanged(&entry.path(), identity, &name) {
            // Unknown, partially written or replaced content stays in place
            // for manual cleanup; it is never deleted.
            continue;
        }
    }
    Ok(())
}

fn is_product_owned_name(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    name.eq_ignore_ascii_case(SERVICE_BINARY_FILE)
        || name.eq_ignore_ascii_case(INSTALL_RECORD_FILE)
        || name.eq_ignore_ascii_case(OWNER_SID_FILE)
        || name.eq_ignore_ascii_case(WINDIVERT_RECORD_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STATE_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_LOCK_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_BACKUP_DIR)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STAGING_DIR)
        || adpi_config::UPDATE_PAYLOAD_FILES
            .iter()
            .any(|payload| name.eq_ignore_ascii_case(payload))
        || CONFIG_FILES
            .iter()
            .any(|config| name.eq_ignore_ascii_case(config))
        || recorded_files
            .iter()
            .any(|file| file.name.eq_ignore_ascii_case(name))
        || is_product_temporary(name, recorded_files)
}

/// Recognises the atomic temporaries the updater and installers publish in
/// the install root, so an interrupted write is product garbage rather than a
/// preserved foreign file.
fn is_product_temporary(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    let rest = name.strip_prefix('.').unwrap_or(name);
    let bases = std::iter::once(SERVICE_BINARY_FILE)
        .chain(std::iter::once(INSTALL_RECORD_FILE))
        .chain(std::iter::once(OWNER_SID_FILE))
        .chain(std::iter::once(WINDIVERT_RECORD_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_STATE_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_LOCK_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_BACKUP_DIR))
        .chain(std::iter::once(adpi_config::UPDATE_STAGING_DIR))
        .chain(adpi_config::UPDATE_PAYLOAD_FILES.iter().copied())
        .chain(CONFIG_FILES.iter().copied())
        .chain(recorded_files.iter().map(|file| file.name.as_str()));
    bases.into_iter().any(|base| {
        // The name is user-controlled and need not be ASCII; slicing at a byte
        // index inside a character would panic, so only accept a boundary that
        // falls after the whole prefix.
        let Some(tail) = rest
            .get(..base.len())
            .filter(|head| head.eq_ignore_ascii_case(base))
            .map(|_| &rest[base.len()..])
        else {
            return false;
        };
        let Some(body) = tail.strip_prefix('.') else {
            return false;
        };
        if body == "tmp" {
            return true;
        }
        if let Some(pid) = body.strip_prefix("tmp-") {
            return !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit());
        }
        // A crashed self-update leaves `.<name>.<pid>.<seq>.old`.
        if let Some(body) = body.strip_suffix(".old") {
            let parts: Vec<&str> = body.split('.').collect();
            return parts.len() == 2
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
        }
        let Some(body) = body.strip_suffix(".tmp") else {
            return false;
        };
        let parts: Vec<&str> = body.split('.').collect();
        matches!(parts.len(), 2 | 3)
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

fn collect_unrecorded_entries(
    install_root: &Path,
    recorded_files: &[WindivertFileRecord],
    preserved: &mut Vec<String>,
) -> Result<(), ServiceControlError> {
    let entries = match std::fs::read_dir(install_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            ))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(io_error(
                "the install root contains a non-Unicode entry name",
            ));
        };
        if !is_product_owned_name(&name, recorded_files) {
            preserved.push(name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod windivert_install_order_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct OneShotVerifier(Mutex<Option<VerifiedWindivertPackage>>);

    impl WindivertPackageVerifier for OneShotVerifier {
        fn verify(
            &self,
            _package: &Path,
            _anchor: &WindivertTrustAnchor,
        ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
            Ok(self
                .0
                .lock()
                .expect("verifier lock")
                .take()
                .expect("one verification"))
        }
    }

    struct CountingSelfTest(AtomicUsize);

    impl WindivertSelfTest for CountingSelfTest {
        fn check(&self, _install_root: &Path) -> Result<(), ServiceControlError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn a_destination_hash_mismatch_skips_the_loader_self_test() {
        let root = std::env::temp_dir().join(format!(
            "adpi-windivert-order-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let package = root.join("package");
        let install_root = root.join("install");
        let data_root = root.join("data");
        std::fs::create_dir_all(&package).expect("package");
        std::fs::create_dir_all(&install_root).expect("install root");
        std::fs::create_dir_all(&data_root).expect("data root");
        for (name, bytes) in [
            (WINDIVERT_DLL_FILE, b"synthetic DLL".as_slice()),
            (WINDIVERT_SYS_FILE, b"synthetic SYS".as_slice()),
            (
                WINDIVERT_LICENSE_FILE,
                b"GNU Lesser General Public License version 3".as_slice(),
            ),
            (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT.as_bytes()),
            (
                WINDIVERT_SOURCE_OFFER_FILE,
                WINDIVERT_SOURCE_OFFER_TEXT.as_bytes(),
            ),
        ] {
            std::fs::write(package.join(name), bytes).expect("package file");
        }
        let mut anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
        let mut files = Vec::new();
        for name in [
            WINDIVERT_DLL_FILE,
            WINDIVERT_SYS_FILE,
            WINDIVERT_LICENSE_FILE,
            WINDIVERT_NOTICE_FILE,
            WINDIVERT_SOURCE_OFFER_FILE,
        ] {
            let (sha256, size) = sha256_file_hex(&package.join(name)).expect("digest");
            if name == WINDIVERT_DLL_FILE {
                anchor.x64.dll_sha256 = sha256.clone();
                anchor.x64.dll_size = size;
            } else if name == WINDIVERT_SYS_FILE {
                anchor.x64.sys_sha256 = sha256.clone();
                anchor.x64.sys_size = size;
            }
            files.push(VerifiedWindivertFile::new(
                name.to_owned(),
                package.join(name),
                sha256,
                size,
            ));
        }
        let (license_sha256, license_size) =
            sha256_file_hex(&package.join(WINDIVERT_LICENSE_FILE)).expect("license digest");
        anchor.license_sha256 = license_sha256;
        anchor.license_size = license_size;
        anchor.package_sha256 = "0".repeat(64);
        anchor.package_size = 1;
        let verified = VerifiedWindivertPackage::new(
            WindivertPackageKind::Zip,
            Some(anchor.package_sha256.clone()),
            Some(anchor.package_size),
            package.clone(),
            files,
            anchor.x64.publisher_thumbprint.clone(),
        )
        .with_documents_root(package);
        let verifier = OneShotVerifier(Mutex::new(Some(verified)));
        let self_test = CountingSelfTest(AtomicUsize::new(0));
        let installer = WindivertInstaller::new(&verifier, &self_test, anchor);
        let options = WindivertInstallOptions {
            package: root.join("fake.zip"),
            install_root: install_root.clone(),
            data_root,
        };

        let error = installer
            .install_with_hook(&options, |install_root| {
                std::fs::write(install_root.join(WINDIVERT_DLL_FILE), b"tampered")
                    .map_err(|error| io_error(error.to_string()))
            })
            .expect_err("a destination mismatch must fail");

        assert!(error.to_string().contains("after copying"), "{error}");
        assert_eq!(
            self_test.0.load(Ordering::SeqCst),
            0,
            "the loader self-test must not run on a destination mismatch"
        );
        assert_eq!(
            std::fs::read_dir(&install_root)
                .expect("install root")
                .count(),
            0,
            "the failed attempt rolls every copied file back"
        );
        assert!(!options.data_root.join(WINDIVERT_RECORD_FILE).exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod updater_install_root_names {
    use super::*;

    #[test]
    fn updater_artifacts_are_product_owned() {
        for name in [
            adpi_config::UPDATE_STATE_FILE,
            adpi_config::UPDATE_LOCK_FILE,
            adpi_config::UPDATE_BACKUP_DIR,
            adpi_config::UPDATE_STAGING_DIR,
            adpi_config::CLI_BINARY_FILE,
            adpi_config::VERIFIER_SCRIPT_FILE,
            ".adpi-cli.exe.4242.7.tmp",
            ".adpi-cli.exe.tmp",
            ".adpi-cli.exe.tmp-4242",
            ".adpi-service.exe.4242.7.tmp",
            ".adpi-service.exe.4242.7.old",
            ".adpi-service.exe.4242.1700000000.7.tmp",
        ] {
            assert!(
                is_product_owned_name(name, &[]),
                "{name} belongs to the product"
            );
        }
        for name in [
            ".update-backup-evil",
            ".adpi-service.exe.7.tmp",
            ".adpi-service.exe.4242.old",
            ".adpi-service.exe.4x42.7.old",
            ".adpi-cli.exe.tmp-x",
            "\u{430}\u{43a}\u{442}\u{438}\u{432}\u{43d}\u{44b}\u{439}.toml.1.2.tmp",
        ] {
            assert!(
                !is_product_owned_name(name, &[]),
                "{name} must stay foreign"
            );
        }
    }
}
