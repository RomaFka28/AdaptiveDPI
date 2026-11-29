//! Production loader for the official WinDivert DLL.
//!
//! The adapter in crate::divert never imports a WinDivert symbol: it calls
//! through a WinDivertBinding table. This module fills that table from the DLL
//! that the installer placed in the product install root, and it is the only
//! place that loads a module at run time.
//!
//! # Trust boundary
//!
//! A path alone is not a trust anchor. The loader therefore:
//!
//! * rejects an empty or relative install root before any path resolution,
//!   and walks every component from the volume root down to the install root,
//!   rejecting each one that is a reparse point. Checking only the install
//!   root and the DLL is not enough: a junction above the root redirects the
//!   whole subtree, and `GetFileAttributesW` on a path below it reports the
//!   target's attributes, so the link itself stays invisible;
//! * requires the install root to be a real directory, not a file;
//! * requires WinDivert.dll to be a regular file, rejects every reparse point
//!   (symlink, junction, mount point, app-exec link) and confirms that the
//!   canonical DLL path still lives directly under the canonical install root;
//! * loads the module by absolute path with
//!   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32, so the
//!   dependency search never includes the current directory, PATH or other
//!   default directories;
//! * resolves every export by name and frees the module again if one is
//!   missing.
//!
//! The install root itself must be protected by the installer (an
//! administrator-owned directory with owner-only write access). The loader
//! cannot prove that every ancestor is protected, and it does not try to: a
//! writable install root would let an attacker replace the DLL between the
//! checks and LoadLibraryExW. That guarantee belongs to the installer and the
//! release checklist.
//!
//! Loading the DLL does not install or start the WinDivert driver. Only a
//! successful WinDivertOpen does that, and no code in this crate calls it
//! outside an explicitly approved driver window.
//!
//! # Lifetime and why the accessor is unsafe
//!
//! LoadedWinDivert owns the module reference and its Drop calls FreeLibrary
//! after the caller has closed every handle. The table it holds is a `Copy`
//! struct of raw code pointers, so a safe copying accessor would let safe code
//! carry the table past the module:
//!
//! ```text
//! let table = loaded.binding(); // safe copy under the old signature
//! drop(loaded);                 // FreeLibrary
//! table.open(...);              // jumps into an unloaded module
//! ```
//!
//! Returning a reference would not close that hole either: because the table is
//! `Copy`, the caller can dereference-copy it out and the borrow ends
//! immediately, which the compiler accepts. The only sound accessor in safe
//! Rust is therefore an `unsafe fn` whose caller promises that every use of the
//! returned table ends before the loader is dropped. Safe code cannot obtain the
//! loaded table at all: it may only assemble one from its own function pointers
//! (mocks) or opt into this contract.
//!
//! `WinDivertBinding` itself stays `Copy` because the adapter boundary takes it
//! by value. That is a Task 3 composition concern: the composition root must
//! keep the LoadedWinDivert alive for as long as any adapter built from its
//! table, and must drop the adapter before the loader.
//!
//! # Unsafe
//!
//! The module contains the smallest possible unsafe surface: Win32 module
//! loading, attribute queries, export resolution and module release. Every
//! block carries a SAFETY comment. `LoadedWinDivert::binding` is itself unsafe for
//! the lifetime reason above: it hands out code pointers whose validity is tied
//! to a value that the type system cannot pin them to.

use std::fmt;
use std::io;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use crate::binding::{
    WinDivertCloseFn, WinDivertGetLastErrorFn, WinDivertGetParamFn, WinDivertOpenFn,
    WinDivertRecvFn, WinDivertSendFn, WinDivertSetParamFn, WinDivertShutdownFn,
};
use crate::divert::WinDivertBinding;

/// File name of the user-mode WinDivert library inside the install root.
pub const DLL_FILE_NAME: &str = "WinDivert.dll";

/// ERROR_INVALID_NAME: the path contains a character Win32 cannot accept.
const ERROR_INVALID_NAME: u32 = 123;
/// ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND.
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
/// ERROR_ACCESS_DENIED.
const ERROR_ACCESS_DENIED: u32 = 5;
/// ERROR_BAD_EXE_FORMAT and ERROR_EXE_MACHINE_TYPE_MISMATCH.
const ERROR_BAD_EXE_FORMAT: u32 = 193;
const ERROR_EXE_MACHINE_TYPE_MISMATCH: u32 = 216;

/// Why the production loader refused to produce a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoaderError {
    /// The install root or WinDivert.dll does not exist.
    Missing,
    /// The install root is not a directory or the DLL path is not a regular
    /// file.
    NotRegularFile,
    /// The install root or the DLL is, or resolves through, a reparse point.
    ReparsePoint,
    /// Windows denied access to the install root or the DLL.
    AccessDenied,
    /// Path resolution or LoadLibraryExW failed with the carried Win32 code.
    LoadLibrary(u32),
    /// The loaded module does not export the named function.
    ///
    /// The module reference is released before this error is returned.
    MissingExport(&'static str),
    /// The image is not a valid x64 image: either another machine type or a
    /// corrupt/non-PE file. Win32 reports ERROR_BAD_EXE_FORMAT for both, so the
    /// two cases cannot be told apart at load time.
    ArchitectureMismatch,
}

impl fmt::Display for LoaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("WinDivert.dll is missing from the install root"),
            Self::NotRegularFile => f.write_str("the WinDivert install path is not a regular file"),
            Self::ReparsePoint => {
                f.write_str("the WinDivert install path contains a reparse point")
            }
            Self::AccessDenied => f.write_str("access to WinDivert.dll is denied"),
            Self::LoadLibrary(code) => write!(f, "WinDivert loader failed: Win32 error {code}"),
            Self::MissingExport(name) => write!(f, "WinDivert.dll does not export {name}"),
            Self::ArchitectureMismatch => f.write_str(
                "WinDivert.dll is not a valid x64 image (wrong machine type or corrupt image)",
            ),
        }
    }
}

impl std::error::Error for LoaderError {}

/// A loaded WinDivert module and the function table resolved from it.
///
/// Dropping the value calls FreeLibrary, so the table is valid only while the
/// value is alive. Obtaining a copy is therefore an unsafe operation: see
/// [`LoadedWinDivert::binding`].
pub struct LoadedWinDivert {
    module: HMODULE,
    binding: WinDivertBinding,
}

// SAFETY: a module handle is a process-wide reference owned by the value. The
// Win32 loader and FreeLibrary are safe to call from any thread, and the
// function pointers in the binding are immutable code addresses that stay
// valid while this value owns the module reference. No thread may drop the
// value while another thread is inside a call through the binding; the
// composition root enforces that by joining the packet thread before Drop.
unsafe impl Send for LoadedWinDivert {}

impl fmt::Debug for LoadedWinDivert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedWinDivert")
            .field("module", &self.module)
            .finish_non_exhaustive()
    }
}

impl LoadedWinDivert {
    /// Returns a copy of the resolved WinDivert function table.
    ///
    /// # Safety
    ///
    /// Every use of the returned table must end before `self` is dropped,
    /// because Drop calls FreeLibrary and the table would then point into an
    /// unloaded module. The table is `Copy` and carries no lifetime, so the
    /// compiler cannot enforce that ordering: do not store it in a value that
    /// can outlive this loader, do not move it into a task that may finish
    /// later, and never call it after `drop(loaded)`. The composition root keeps
    /// the LoadedWinDivert alive for the whole life of the adapter that uses its
    /// table, and drops the adapter first.
    #[must_use]
    pub unsafe fn binding(&self) -> WinDivertBinding {
        self.binding
    }
}

impl Drop for LoadedWinDivert {
    fn drop(&mut self) {
        // SAFETY: this value holds exactly one successful LoadLibraryExW
        // reference, and it is released exactly once here. The caller's
        // contract keeps every handle and binding copy inside this lifetime.
        unsafe {
            FreeLibrary(self.module);
        }
    }
}

/// Loads WinDivert.dll from a trusted install root and resolves its exports.
///
/// The install root is used only to locate WinDivert.dll. The DLL is loaded by
/// its canonical absolute path; see the module documentation for the exact
/// checks. No driver is installed or started here.
///
/// # Errors
///
/// Returns LoaderError when the install root is empty or relative (reported as
/// LoadLibrary(123), ERROR_INVALID_NAME), or when the root or DLL is missing,
/// is not a regular file, is a reparse point or sits below one, is unreadable,
/// has the wrong architecture, fails to load or misses one of the required
/// exports.
pub fn load_from_install_root(install_root: &Path) -> Result<LoadedWinDivert, LoaderError> {
    if install_root.as_os_str().is_empty() || !install_root.is_absolute() {
        // std::path::absolute would resolve a relative root against the current
        // directory, which is not a trust anchor, and an empty root has no
        // meaning at all. ERROR_INVALID_NAME says which input was wrong.
        return Err(LoaderError::LoadLibrary(ERROR_INVALID_NAME));
    }
    let root = std::path::absolute(install_root).map_err(map_io_error)?;
    reject_reparse_ancestors(&root)?;
    let root_attributes = file_attributes(&root)?;
    if root_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(LoaderError::ReparsePoint);
    }
    if root_attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(LoaderError::NotRegularFile);
    }
    let canonical_root = std::fs::canonicalize(&root).map_err(map_io_error)?;

    let dll = root.join(DLL_FILE_NAME);
    let dll_attributes = file_attributes(&dll)?;
    if dll_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(LoaderError::ReparsePoint);
    }
    if dll_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(LoaderError::NotRegularFile);
    }

    let canonical_dll = std::fs::canonicalize(&dll).map_err(map_io_error)?;
    if !same_path(&canonical_dll, &canonical_root.join(DLL_FILE_NAME)) {
        // A path that canonicalizes outside its own root was redirected by a
        // link that appeared after the attribute check.
        return Err(LoaderError::ReparsePoint);
    }

    let wide = wide_path(&canonical_dll)?;
    // SAFETY: wide is a NUL-terminated UTF-16 path; the module handle is
    // returned to the caller and owns the reference. The search flags keep the
    // dependency lookup inside the DLL directory and System32.
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        // SAFETY: GetLastError is read immediately after the failing call on
        // this thread, before any other Win32 call can replace the slot.
        return Err(load_error(unsafe { GetLastError() }));
    }

    let guard = ModuleGuard(module);
    // SAFETY: the guard owns a valid module reference for the duration of the
    // resolution. On error the guard drops and releases the module.
    let binding = unsafe { resolve_binding(guard.0)? };
    let module = guard.into_raw();
    Ok(LoadedWinDivert { module, binding })
}

/// Rejects a reparse point anywhere between the volume root and `path`.
///
/// Each prefix is queried on its own. `GetFileAttributesW` resolves a junction
/// for every component below it, so a check on `path` alone reports the
/// target's attributes and cannot see the link that redirected it. The link
/// itself always carries FILE_ATTRIBUTE_REPARSE_POINT.
fn reject_reparse_ancestors(path: &Path) -> Result<(), LoaderError> {
    let mut chain: Vec<&Path> = path.ancestors().collect();
    chain.reverse();
    for component in chain {
        if component.as_os_str().is_empty() {
            continue;
        }
        if file_attributes(component)? & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(LoaderError::ReparsePoint);
        }
    }
    Ok(())
}

/// Turns a path into a wide, NUL-terminated path.
///
/// Interior NULs are rejected: encoding them would silently truncate the path
/// and let Win32 read a different file than the one the loader validated.
fn wide_path(path: &Path) -> Result<Vec<u16>, LoaderError> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(LoaderError::LoadLibrary(ERROR_INVALID_NAME));
    }
    wide.push(0);
    Ok(wide)
}

/// Reads Win32 file attributes and translates the last-error code.
fn file_attributes(path: &Path) -> Result<u32, LoaderError> {
    let wide = wide_path(path)?;
    // SAFETY: wide is a NUL-terminated path that lives for the call.
    let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        // SAFETY: read immediately after the failing call on this thread.
        Err(load_error(unsafe { GetLastError() }))
    } else {
        Ok(attributes)
    }
}

/// Compares two canonical paths without depending on the on-disk case.
fn same_path(left: &Path, right: &Path) -> bool {
    left.as_os_str().eq_ignore_ascii_case(right.as_os_str())
}

/// Translates a Win32 last-error code from the path or load stage.
fn load_error(code: u32) -> LoaderError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => LoaderError::Missing,
        ERROR_ACCESS_DENIED => LoaderError::AccessDenied,
        ERROR_BAD_EXE_FORMAT | ERROR_EXE_MACHINE_TYPE_MISMATCH => LoaderError::ArchitectureMismatch,
        _ => LoaderError::LoadLibrary(code),
    }
}

/// Translates an std I/O failure from the canonicalization stage.
fn map_io_error(error: io::Error) -> LoaderError {
    match error.kind() {
        io::ErrorKind::NotFound => LoaderError::Missing,
        io::ErrorKind::PermissionDenied => LoaderError::AccessDenied,
        io::ErrorKind::InvalidInput => LoaderError::LoadLibrary(ERROR_INVALID_NAME),
        _ => LoaderError::LoadLibrary(error.raw_os_error().unwrap_or(0) as u32),
    }
}

/// Owns one LoadLibraryExW reference until the binding is complete.
struct ModuleGuard(HMODULE);

impl ModuleGuard {
    /// Gives the reference to LoadedWinDivert without calling FreeLibrary.
    fn into_raw(self) -> HMODULE {
        let module = self.0;
        mem::forget(self);
        module
    }
}

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns exactly one successful load reference.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

/// Resolves all eight table entries. On failure the caller frees the module.
///
/// # Safety
///
/// module must be a live module handle that the caller owns a reference to.
unsafe fn resolve_binding(module: HMODULE) -> Result<WinDivertBinding, LoaderError> {
    macro_rules! export {
        ($module:expr, $name:literal, $ty:ty) => {{
            // SAFETY: GetProcAddress reads a NUL-terminated export name and a
            // live module handle. The name literal is static.
            match unsafe { GetProcAddress($module, concat!($name, "\0").as_ptr()) } {
                // SAFETY: every WinDivert export has the C signature declared
                // in binding.rs. FARPROC and this function pointer have the
                // same size on x64, and the Some case guarantees non-null.
                Some(proc) => mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(proc),
                None => return Err(LoaderError::MissingExport($name)),
            }
        }};
    }

    let open: WinDivertOpenFn = export!(module, "WinDivertOpen", WinDivertOpenFn);
    let recv: WinDivertRecvFn = export!(module, "WinDivertRecv", WinDivertRecvFn);
    let send: WinDivertSendFn = export!(module, "WinDivertSend", WinDivertSendFn);
    let shutdown: WinDivertShutdownFn = export!(module, "WinDivertShutdown", WinDivertShutdownFn);
    let close: WinDivertCloseFn = export!(module, "WinDivertClose", WinDivertCloseFn);
    let set_param: WinDivertSetParamFn = export!(module, "WinDivertSetParam", WinDivertSetParamFn);
    let get_param: WinDivertGetParamFn = export!(module, "WinDivertGetParam", WinDivertGetParamFn);

    let kernel32_name = wide_path(Path::new("kernel32.dll"))?;
    // SAFETY: kernel32 is always loaded; GetModuleHandleW does not take a new
    // reference, so there is nothing to release. A null handle is treated as a
    // missing export rather than being dereferenced.
    let kernel32 = unsafe { GetModuleHandleW(kernel32_name.as_ptr()) };
    if kernel32.is_null() {
        return Err(LoaderError::MissingExport("GetLastError"));
    }
    let get_last_error: WinDivertGetLastErrorFn =
        export!(kernel32, "GetLastError", WinDivertGetLastErrorFn);

    Ok(WinDivertBinding::new(
        open,
        recv,
        send,
        shutdown,
        close,
        set_param,
        get_param,
        get_last_error,
    ))
}

#[cfg(test)]
mod tests {
    use super::{load_error, map_io_error, wide_path, LoaderError};
    use std::io;
    use std::path::Path;

    #[test]
    fn bad_exe_format_covers_wrong_machine_and_corrupt_images() {
        // 193 is also reported for a file that is not a PE image at all, so the
        // variant names both causes; 216 is the explicit machine mismatch.
        assert_eq!(load_error(193), LoaderError::ArchitectureMismatch);
        assert_eq!(load_error(216), LoaderError::ArchitectureMismatch);
        assert_eq!(
            LoaderError::ArchitectureMismatch.to_string(),
            "WinDivert.dll is not a valid x64 image (wrong machine type or corrupt image)"
        );
    }

    #[test]
    fn missing_and_denied_win32_codes_keep_their_meaning() {
        assert_eq!(load_error(2), LoaderError::Missing);
        assert_eq!(load_error(3), LoaderError::Missing);
        assert_eq!(load_error(5), LoaderError::AccessDenied);
        assert_eq!(load_error(87), LoaderError::LoadLibrary(87));
    }

    #[test]
    fn an_interior_nul_cannot_truncate_the_validated_path() {
        assert_eq!(
            wide_path(Path::new("C:\\safe\u{0}C:\\evil")),
            Err(LoaderError::LoadLibrary(123))
        );
    }

    #[test]
    fn io_failures_map_to_loader_errors() {
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::NotFound)),
            LoaderError::Missing
        );
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::PermissionDenied)),
            LoaderError::AccessDenied
        );
        // InvalidInput must never become LoadLibrary(0): 0 is ERROR_SUCCESS and
        // reads like a successful load to any diagnostic that prints it.
        assert_eq!(
            map_io_error(io::Error::from(io::ErrorKind::InvalidInput)),
            LoaderError::LoadLibrary(123)
        );
    }
}
