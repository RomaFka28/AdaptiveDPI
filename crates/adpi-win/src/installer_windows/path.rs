//! Local path validation: rejecting non-local namespaces and reparse points.

use std::ffi::OsString;
use std::os::windows::{ffi::OsStringExt, fs::MetadataExt};
use std::path::{Component, Path, PathBuf, Prefix};

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_UNKNOWN,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use super::io_error;
use crate::service_manager::ServiceControlError;

/// Resolves Windows' shared ProgramData folder through the Shell.
#[must_use]
pub fn system_program_data_directory() -> Option<PathBuf> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: The folder ID is valid and raw is a writable output slot.
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut raw) };
    let path = if status == 0 && !raw.is_null() {
        // SAFETY: On success, the Shell returns an allocated NUL-terminated
        // UTF-16 string that is valid until CoTaskMemFree.
        let path = unsafe {
            let mut len = 0;
            while *raw.add(len) != 0 {
                len += 1;
            }
            OsString::from_wide(std::slice::from_raw_parts(raw, len))
        };
        Some(PathBuf::from(path))
    } else {
        None
    };
    // SAFETY: The output is null or a Shell allocation, including on failure.
    unsafe { CoTaskMemFree(raw.cast()) };
    path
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

pub(super) fn reject_reparse_components(path: &Path) -> Result<(), ServiceControlError> {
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

pub(super) fn canonical_plain_root(root: &Path) -> Result<Option<PathBuf>, ServiceControlError> {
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
