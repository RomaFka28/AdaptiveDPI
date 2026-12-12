//! Protected WinDivert staging directories: creation, identity and cleanup.

use std::fs::File as StdFile;
use std::mem::size_of;
use std::ops::Deref;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND,
    GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, GetFileInformationByHandle, SetFileInformationByHandle,
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    READ_CONTROL,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::installer::{INSTALL_RECORD_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_SOURCE_OFFER_FILE};
use crate::service_manager::ServiceControlError;

use super::path::{canonical_plain_root, validate_local_filesystem_path};
use super::security::{
    create_secured_directory, read_handle_security, read_path_security, write_aces_are_trusted,
    PathSecurity, TRUSTED_INSTALLER_SID,
};
#[cfg(debug_assertions)]
use super::security::{set_dacl_sddl, INSTALL_ROOT_SDDL};
use super::win32::{io_error, is_plain_directory, wide_path, FileGuard};
use super::write_new_file;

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
        // The parent is a shared ProgramData directory. A predictable name
        // lets a local user pre-create all sixteen candidates and block every
        // install, so the name carries a clock nonce as well as pid/counter.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(
            "adpi-windivert-stage-{}-{}-{nonce}",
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
pub(super) fn create_test_staging_directory(
    parent: &Path,
) -> Result<ProtectedStaging, ServiceControlError> {
    validate_local_filesystem_path(parent, "the test staging parent")?;
    if !is_plain_directory(parent)? {
        return Err(io_error(format!(
            "the test staging parent {} must be a plain directory",
            parent.display()
        )));
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        // The parent is a shared ProgramData directory. A predictable name
        // lets a local user pre-create all sixteen candidates and block every
        // install, so the name carries a clock nonce as well as pid/counter.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(
            "adpi-windivert-stage-{}-{}-{nonce}",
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

pub(super) struct OpenedObject {
    pub(super) handle: FileGuard,
    pub(super) attributes: u32,
    pub(super) volume: u32,
    pub(super) index: u64,
    pub(super) size: u64,
    pub(super) security: PathSecurity,
}

pub(super) fn open_no_follow(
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

pub(super) fn delete_open_object(
    object: &OpenedObject,
    label: &str,
) -> Result<(), ServiceControlError> {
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
    // Both shapes are accepted: `stage-<pid>-<counter>` from older builds and
    // `stage-<pid>-<counter>-<nonce>` from the clock-nonce name.
    let parts: Vec<&str> = rest.splitn(3, '-').collect();
    if !matches!(parts.len(), 2 | 3) {
        return None;
    }
    if parts
        .iter()
        .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    parts[0].parse().ok()
}

#[cfg(test)]
mod tests {
    use super::stage_creator_pid;

    #[test]
    fn a_stage_name_parses_with_and_without_the_clock_nonce() {
        assert_eq!(
            stage_creator_pid("adpi-windivert-stage-4242-0-123456789"),
            Some(4242)
        );
        assert_eq!(stage_creator_pid("adpi-windivert-stage-4242-0"), Some(4242));
        assert_eq!(stage_creator_pid("adpi-windivert-stage-x-0-1"), None);
        assert_eq!(stage_creator_pid("adpi-windivert-stage-4242"), None);
    }
}

fn stage_creator_is_alive(name: &str) -> bool {
    let Some(pid) = stage_creator_pid(name) else {
        // A name without a parseable creator pid is uncertain, so preserve.
        return true;
    };
    if pid == 0 {
        return true;
    }
    process_is_alive(pid)
}

/// True when a process with this pid exists (or access cannot prove otherwise).
pub(crate) fn process_is_alive(pid: u32) -> bool {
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

pub(super) type StageIdentity = (u32, u64);

pub(super) fn stage_identity(path: &Path) -> Option<StageIdentity> {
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
pub(super) fn cleanup_staging(
    path: &Path,
    lock: Option<StdFile>,
    expected: Option<StageIdentity>,
) -> bool {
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
pub(super) enum DeleteOutcome {
    Absent,
    StillPresent,
}

/// Closes the delete handle and checks that the directory entry is really gone.
///
/// A delete-on-close disposition is only pending while another handle keeps
/// the object open; callers must not report such an object removed or delete
/// its ownership records.
pub(super) fn finish_delete(object: OpenedObject, path: &Path) -> DeleteOutcome {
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
        eprintln!("REAPDBG {}: no expected identity", stage.display());
        return false;
    };
    let metadata = match std::fs::symlink_metadata(stage) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("REAPDBG {}: metadata {error}", stage.display());
            return false;
        }
    };
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        eprintln!("REAPDBG {}: not plain dir", stage.display());
        return false;
    }
    eprintln!(
        "REAPDBG {}: owned={} active={} marker={} creator_alive={} layout={:?}",
        stage.display(),
        stage_is_owned(stage),
        stage_is_active(stage),
        stage_marker_is_valid(stage),
        stage_creator_is_alive(name),
        validate_stage_layout(stage).map_err(|e| e.to_string())
    );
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
    eprintln!(
        "REAPDBG {}: identity_final={:?} expected={:?}",
        stage.display(),
        stage_identity(stage),
        Some(expected)
    );
    if stage_identity(stage) != Some(expected) {
        return false;
    }
    let cleaned = cleanup_staging(stage, None, Some(expected));
    eprintln!("REAPDBG {}: cleanup={cleaned}", stage.display());
    cleaned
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
    {
        let sec_dbg = match super::security::read_path_security(stage) {
            Ok(s) => format!(
                "owner={} aces={}",
                s.owner_sid,
                s.aces
                    .iter()
                    .map(|a| format!("{}:mask={:x}:flags={}", a.sid, a.mask, a.flags))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Err(e) => format!("ERR {e}"),
        };
        eprintln!(
            "REAPDBG owned-check {}: marker={marker} acl={acl} trusted={trusted_owner} {sec_dbg}",
            stage.display()
        );
    }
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
