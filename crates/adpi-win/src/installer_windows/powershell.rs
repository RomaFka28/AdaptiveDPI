//! System PowerShell resolution, verifier-script validation, and PowerShell output decoding.

use std::path::{Component, Path, PathBuf, Prefix};
use std::process::Command;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP, MB_ERR_INVALID_CHARS};
use windows_sys::Win32::System::Console::GetConsoleOutputCP;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

use crate::service_manager::ServiceControlError;

use super::security::{require_protected_ancestry, require_verifier_object_acl};
use super::validate_local_filesystem_path;
use super::win32::{io_error, is_plain_directory, require_regular_file_path};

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

pub(super) fn short_process_message(stderr: &[u8], stdout: &[u8]) -> String {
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

pub(super) fn extract_zip(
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

pub(super) fn sanitize_powershell_environment(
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

/// Strictly decodes PowerShell redirected output from the active console
/// output code page (or `CP_OEMCP` when the process has no attached console).
///
/// PowerShell 5.1 writes redirected stdout using `[Console]::OutputEncoding`,
/// which follows `GetConsoleOutputCP()` (for example `65001`/UTF-8 in ConPTY
/// or `CP_OEMCP` such as CP866 in classic conhost and headless services).
/// Unlike [decode_console_output], invalid bytes or malformed UTF-16 are an
/// error, so a damaged verifier result cannot silently become JSON.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when MultiByteToWideChar rejects a byte
/// sequence or the result is not valid UTF-16.
pub fn decode_console_output_strict(bytes: &[u8]) -> Result<String, ServiceControlError> {
    // SAFETY: GetConsoleOutputCP takes no pointers and returns 0 when no
    // console is attached.
    let active_cp = unsafe { GetConsoleOutputCP() };
    let code_page = if active_cp != 0 { active_cp } else { CP_OEMCP };
    decode_code_page_strict(bytes, code_page)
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
