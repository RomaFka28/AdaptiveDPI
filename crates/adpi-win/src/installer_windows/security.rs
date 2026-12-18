//! Security descriptors, path ACLs and protected-ancestry checks for the installer.

use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_OWNER, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_SUCCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, SetFileSecurityW,
    SetKernelObjectSecurity, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING,
    WRITE_DAC,
};

use super::reject_reparse_components;
use super::win32::{
    flush, io_error, sid_to_string, wide_path, win32_error, write_bytes, FileGuard,
    OwnedDescriptor, OwnedSecurityDescriptor,
};
use crate::installer::validated_owner_sid;
use crate::ipc_server::current_user_sid;
use crate::owner_file::{read_owner_sid, OwnerFilePolicy, MAX_OWNER_SID_BYTES};
use crate::service_manager::ServiceControlError;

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
    reject_reparse_components(path)?;
    let descriptor = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let mut dacl_present = 0i32;
    let mut dacl: *mut ACL = null_mut();
    let mut dacl_defaulted = 0i32;
    // SAFETY: descriptor.0 is a valid security descriptor built from SDDL.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    } == 0
    {
        return Err(win32_error("GetSecurityDescriptorDacl", path));
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor.0` is a valid security descriptor populated by
    // OwnedSecurityDescriptor::from_sddl; `control` and `revision` are valid aligned out-pointers.
    let info_bits =
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } != 0
            && (control & SE_DACL_PROTECTED) != 0
        {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION
        };

    let path_wide = wide_path(path);
    // SAFETY: path_wide is NUL-terminated; FILE_FLAG_OPEN_REPARSE_POINT prevents
    // following a reparse point on the target and FILE_FLAG_BACKUP_SEMANTICS
    // allows opening directories.
    let handle = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let _ = (dacl_present, dacl, dacl_defaulted);
    if handle == INVALID_HANDLE_VALUE {
        // Win32 CreateFileW implicitly adds SYNCHRONIZE | FILE_READ_ATTRIBUTES,
        // which fails with ERROR_ACCESS_DENIED when an owner-only DACL (e.g.
        // D:P(SY)(BA)) omits those bits. Fall back to SetFileSecurityW after
        // reparse-point validation.
        // SAFETY: GetLastError takes no arguments and reads the error from CreateFileW.
        if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
            reject_reparse_components(path)?;
            // SAFETY: `path_wide` is NUL-terminated, non-reparse components were verified
            // above, and `descriptor.0` is a valid security descriptor.
            let applied = unsafe { SetFileSecurityW(path_wide.as_ptr(), info_bits, descriptor.0) };
            if applied == 0 {
                return Err(win32_error("SetFileSecurityW", path));
            }
            return Ok(());
        }
        return Err(win32_error("CreateFileW(WRITE_DAC)", path));
    }
    let _guard = FileGuard(handle);

    // SAFETY: handle is open with WRITE_DAC and descriptor.0 is a valid
    // security descriptor; SetKernelObjectSecurity applies only to this handle
    // without propagating to existing child entries.
    let applied = unsafe { SetKernelObjectSecurity(handle, info_bits, descriptor.0) };
    if applied == 0 {
        return Err(win32_error("SetKernelObjectSecurity", path));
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

pub(super) fn read_handle_security(
    handle: HANDLE,
    label: &str,
) -> Result<PathSecurity, ServiceControlError> {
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

    // SAFETY: the DACL is valid until the descriptor guard drops.
    let parsed = unsafe { crate::acl::read_win32_acl(dacl) }
        .map_err(|error| io_error(format!("invalid DACL for {label}: {error}")))?;

    let mut aces = Vec::with_capacity(parsed.aces.len());
    for ace in parsed.aces {
        match ace {
            crate::acl::ParsedAce::Allow { sid, mask, flags } => {
                aces.push(PathAce { sid, mask, flags });
            }
            crate::acl::ParsedAce::Other { ace_type, .. } => {
                return Err(io_error(format!(
                    "{label} contains ACE type {ace_type} which is not modelled"
                )));
            }
        }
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

pub(super) const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const INHERIT_ONLY_ACE: u8 = 0x08;

pub(super) fn require_staging_root_acl(path: &Path) -> Result<(), ServiceControlError> {
    // The staging root is the install data root created by this elevated
    // installer; its owner may be the installing administrator. It is not the
    // verifier deployment root, so only the write ACE policy remains strict.
    let mut allowed = allowed_verifier_owners();
    if let Ok(sid) = current_user_sid() {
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

pub(super) fn require_verifier_object_acl(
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
        if let Ok(sid) = current_user_sid() {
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

pub(super) fn require_protected_ancestry(script: &Path) -> Result<(), ServiceControlError> {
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
