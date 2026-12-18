//! Start-menu shortcuts and the Windows uninstall registry entry.
//!
//! Everything that leaves the process is built here first: PowerShell command
//! strings and `reg.exe` argument vectors are pure functions with unit tests,
//! and execution only forwards them to a subprocess.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use adpi_win::installer_windows::system_powershell;
#[cfg(windows)]
use windows_sys::Win32::Foundation::S_OK;
#[cfg(windows)]
use windows_sys::Win32::System::Com::CoTaskMemFree;
#[cfg(windows)]
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, SHGetKnownFolderPath,
};

use crate::SetupFailure;

const SHORTCUT_PS_SCRIPT: &str = "\
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:ADPI_LNK_PATH); \
$s.TargetPath = $env:ADPI_LNK_TARGET; \
$s.Arguments = $env:ADPI_LNK_ARGS; \
$s.WorkingDirectory = $env:ADPI_LNK_WORKDIR; \
$s.Save()";

/// Registry key of the Add/Remove Programs entry.
pub const UNINSTALL_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI";

/// File names of the Start-menu links, in creation order.
pub const SHORTCUT_FILES: [&str; 2] = ["AdaptiveDPI.lnk", "Удалить AdaptiveDPI.lnk"];

/// Values of the Add/Remove Programs entry.
///
/// The quiet uninstall string ends with `--uninstall --no-pause`: without
/// `--no-pause` a silent uninstall would wait forever on the Enter pause.
pub fn uninstall_registry_values(setup_exe: &Path, version: &str) -> Vec<(String, String)> {
    let exe = setup_exe.display();
    vec![
        ("DisplayName".to_owned(), "AdaptiveDPI".to_owned()),
        ("DisplayVersion".to_owned(), version.to_owned()),
        ("Publisher".to_owned(), "AdaptiveDPI".to_owned()),
        (
            "UninstallString".to_owned(),
            format!("\"{exe}\" --uninstall"),
        ),
        (
            "QuietUninstallString".to_owned(),
            format!("\"{exe}\" --uninstall --no-pause"),
        ),
        ("NoModify".to_owned(), "1".to_owned()),
        ("NoRepair".to_owned(), "1".to_owned()),
    ]
}

/// `reg.exe` arguments that write one registry value.
///
/// `NoModify` and `NoRepair` are DWORDs, everything else is a string.
pub fn registry_value_args(name: &str, value: &str) -> Vec<String> {
    let kind = match name {
        "NoModify" | "NoRepair" => "REG_DWORD",
        _ => "REG_SZ",
    };
    [
        "add",
        UNINSTALL_KEY,
        "/v",
        name,
        "/t",
        kind,
        "/d",
        value,
        "/f",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// `reg.exe` arguments that remove the whole entry.
pub fn registry_delete_args() -> Vec<String> {
    ["delete", UNINSTALL_KEY, "/f"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Specification of a Windows `.lnk` shortcut passed via environment variables
/// to a fixed `-EncodedCommand` PowerShell script (zero string interpolation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutSpec {
    pub link: PathBuf,
    pub target: PathBuf,
    pub arguments: String,
    pub working_directory: PathBuf,
}

/// Shortcut specs that create the Start-menu links.
pub fn shortcut_specs(start_menu_dir: &Path, setup_exe: &Path) -> Vec<ShortcutSpec> {
    let working_directory = setup_exe
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    [
        (start_menu_dir.join(SHORTCUT_FILES[0]), ""),
        (start_menu_dir.join(SHORTCUT_FILES[1]), "--uninstall"),
    ]
    .into_iter()
    .map(|(link, arguments)| ShortcutSpec {
        link,
        target: setup_exe.to_path_buf(),
        arguments: arguments.to_owned(),
        working_directory: working_directory.clone(),
    })
    .collect()
}

/// Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`.
pub fn encode_powershell_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(windows)]
const MAX_KNOWN_FOLDER_WIDE: usize = 32_768;

#[cfg(windows)]
struct CoTaskMemStr(windows_sys::core::PWSTR);

#[cfg(windows)]
impl Drop for CoTaskMemStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SHGetKnownFolderPath` and is freed once here.
            #[allow(unsafe_code)]
            unsafe {
                CoTaskMemFree(self.0.cast());
            }
        }
    }
}

#[cfg(windows)]
fn known_folder_path(
    folder_id: &windows_sys::core::GUID,
    label: &str,
) -> Result<PathBuf, SetupFailure> {
    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `folder_id` is a valid GUID reference and `raw` receives a
    // CoTaskMem-allocated null-terminated UTF-16 path freed on drop of `CoTaskMemStr`.
    #[allow(unsafe_code)]
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
    if hr != S_OK || raw.is_null() {
        return Err(SetupFailure::plain(format!(
            "Не удалось определить системную папку {label} (код 0x{hr:08x})."
        )));
    }
    let owned = CoTaskMemStr(raw);
    // SAFETY: `owned.0` is a valid non-null CoTaskMem-allocated UTF-16 buffer bounded by
    // `MAX_KNOWN_FOLDER_WIDE`.
    #[allow(unsafe_code)]
    let len = unsafe {
        let mut n = 0usize;
        while n < MAX_KNOWN_FOLDER_WIDE && *owned.0.add(n) != 0 {
            n += 1;
        }
        if n == MAX_KNOWN_FOLDER_WIDE {
            return Err(SetupFailure::plain(format!(
                "Системная папка {label} вернула слишком длинный путь."
            )));
        }
        n
    };
    // SAFETY: `owned.0` points to `len` initialized UTF-16 code units before the NUL terminator.
    #[allow(unsafe_code)]
    let slice = unsafe { std::slice::from_raw_parts(owned.0, len) };
    Ok(PathBuf::from(String::from_utf16_lossy(slice)))
}

/// `%ProgramData%\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI` via Known Folders API.
pub fn start_menu_dir() -> Result<PathBuf, SetupFailure> {
    #[cfg(windows)]
    {
        Ok(known_folder_path(&FOLDERID_CommonPrograms, "Меню Пуск")?.join("AdaptiveDPI"))
    }
    #[cfg(not(windows))]
    {
        let program_data = std::env::var_os("ProgramData")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                SetupFailure::plain("Переменная окружения ProgramData не задана.".to_owned())
            })?;
        Ok(PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("AdaptiveDPI"))
    }
}

/// Creates both Start-menu links through PowerShell.
pub fn create_shortcuts(start_menu_dir: &Path, setup_exe: &Path) -> Result<(), SetupFailure> {
    fs::create_dir_all(start_menu_dir).map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось создать папку ярлыков {}: {error}",
            start_menu_dir.display()
        ))
    })?;
    for spec in shortcut_specs(start_menu_dir, setup_exe) {
        run_shortcut_powershell(&spec)?;
    }
    Ok(())
}

/// Desktop shortcut of the installed copy via Known Folders API (`FOLDERID_Desktop`).
pub fn desktop_shortcut_path() -> Result<PathBuf, SetupFailure> {
    #[cfg(windows)]
    {
        Ok(known_folder_path(&FOLDERID_Desktop, "Рабочий стол")?.join("AdaptiveDPI.lnk"))
    }
    #[cfg(not(windows))]
    {
        let profile = std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                SetupFailure::plain("Переменная окружения USERPROFILE не задана.".to_owned())
            })?;
        Ok(PathBuf::from(profile)
            .join("Desktop")
            .join("AdaptiveDPI.lnk"))
    }
}

/// Pure part of [create_desktop_shortcut] with the link path given.
pub fn desktop_shortcut_spec_in(setup_exe: &Path, link: &Path) -> ShortcutSpec {
    let working_directory = setup_exe
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    ShortcutSpec {
        link: link.to_path_buf(),
        target: setup_exe.to_path_buf(),
        arguments: String::new(),
        working_directory,
    }
}

/// Creates the Desktop shortcut through PowerShell.
pub fn create_desktop_shortcut(setup_exe: &Path) -> Result<(), SetupFailure> {
    let link = desktop_shortcut_path()?;
    let spec = desktop_shortcut_spec_in(setup_exe, &link);
    run_shortcut_powershell(&spec)
}

/// Removes the Desktop shortcut; a missing link is fine.
pub fn remove_desktop_shortcut() -> Result<(), SetupFailure> {
    let link = desktop_shortcut_path()?;
    match fs::remove_file(&link) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось удалить ярлык {}: {error}",
            link.display()
        ))),
    }
}

/// Removes both Start-menu links and the folder when it becomes empty.
pub fn remove_shortcuts() -> Result<(), SetupFailure> {
    let dir = start_menu_dir()?;
    for name in SHORTCUT_FILES {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось удалить ярлык {name}: {error}"
                )))
            }
        }
    }
    match fs::remove_dir(&dir) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось удалить папку ярлыков {}: {error}",
                dir.display()
            )))
        }
    }
    Ok(())
}

/// Writes the Add/Remove Programs entry.
pub fn register_uninstall(setup_exe: &Path, version: &str) -> Result<(), SetupFailure> {
    for (name, value) in uninstall_registry_values(setup_exe, version) {
        let args = registry_value_args(&name, &value);
        let output = run_reg(&args)?;
        if !output.status.success() {
            return Err(reg_failure("add", &output));
        }
    }
    Ok(())
}

/// Removes the Add/Remove Programs entry when it exists.
pub fn remove_uninstall_registry() -> Result<(), SetupFailure> {
    let query = run_reg(&["query", UNINSTALL_KEY])?;
    if !query.status.success() {
        return Ok(());
    }
    let output = run_reg(&registry_delete_args())?;
    if !output.status.success() {
        return Err(reg_failure("delete", &output));
    }
    Ok(())
}

fn run_shortcut_powershell(spec: &ShortcutSpec) -> Result<(), SetupFailure> {
    let sys_ps = system_powershell().map_err(|error| {
        SetupFailure::plain(format!("Не удалось найти системный PowerShell: {error}"))
    })?;
    let encoded = encode_powershell_command(SHORTCUT_PS_SCRIPT);
    let status = Command::new(&sys_ps.powershell)
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .env("ADPI_LNK_PATH", &spec.link)
        .env("ADPI_LNK_TARGET", &spec.target)
        .env("ADPI_LNK_ARGS", &spec.arguments)
        .env("ADPI_LNK_WORKDIR", &spec.working_directory)
        .status()
        .map_err(|error| {
            SetupFailure::plain(format!("Не удалось запустить PowerShell: {error}"))
        })?;
    if !status.success() {
        return Err(SetupFailure::plain(
            "Не удалось создать ярлыки AdaptiveDPI.".to_owned(),
        ));
    }
    Ok(())
}

fn run_reg<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> Result<std::process::Output, SetupFailure> {
    let sys_ps = system_powershell().map_err(|error| {
        SetupFailure::plain(format!("Не удалось найти системный каталог: {error}"))
    })?;
    let reg_exe = sys_ps.system_directory.join("reg.exe");
    Command::new(&reg_exe)
        .args(args)
        .output()
        .map_err(|error| SetupFailure::plain(format!("Не удалось запустить reg.exe: {error}")))
}

fn reg_failure(operation: &str, output: &std::process::Output) -> SetupFailure {
    let stderr = String::from_utf8_lossy(&output.stderr);
    SetupFailure::plain(format!(
        "reg.exe {operation} завершился с ошибкой: {}",
        stderr.trim()
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        desktop_shortcut_path, desktop_shortcut_spec_in, encode_powershell_command,
        registry_delete_args, registry_value_args, shortcut_specs, uninstall_registry_values,
        SHORTCUT_PS_SCRIPT, UNINSTALL_KEY,
    };

    #[test]
    fn quiet_uninstall_string_carries_no_pause() {
        let values = uninstall_registry_values(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            "1.0.0",
        );
        let quiet = values
            .iter()
            .find(|(name, _)| name == "QuietUninstallString")
            .expect("quiet string")
            .1
            .clone();
        assert!(quiet.ends_with("--uninstall --no-pause"), "{quiet}");
        assert!(values
            .iter()
            .any(|(name, value)| name == "NoModify" && value == "1"));
        assert!(values
            .iter()
            .any(|(name, value)| name == "NoRepair" && value == "1"));
    }

    #[test]
    fn registry_values_carry_version_and_quoted_setup_path() {
        let values = uninstall_registry_values(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            "1.0.0",
        );
        assert!(values
            .iter()
            .any(|(name, value)| name == "DisplayVersion" && value == "1.0.0"));
        assert!(values.iter().any(|(name, value)| name == "UninstallString"
            && value == r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall"#));
    }

    #[test]
    fn registry_args_keep_the_key_and_value_as_single_arguments() {
        let args = registry_value_args(
            "QuietUninstallString",
            r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall --no-pause"#,
        );
        assert_eq!(args[0], "add");
        assert_eq!(args[1], UNINSTALL_KEY);
        assert!(args
            .iter()
            .any(|arg| arg
                == r#""C:\Program Files\AdaptiveDPI\adpi-setup.exe" --uninstall --no-pause"#));
        assert!(!args.iter().any(|arg| arg.contains("&&")));

        let dword = registry_value_args("NoModify", "1");
        assert!(dword.windows(2).any(|pair| pair == ["/t", "REG_DWORD"]));
        let delete = registry_delete_args();
        assert_eq!(
            delete,
            vec![
                "delete".to_owned(),
                UNINSTALL_KEY.to_owned(),
                "/f".to_owned()
            ]
        );
    }

    #[test]
    fn shortcut_specs_and_encoded_command_avoid_interpolation() {
        let specs = shortcut_specs(
            Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI"),
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
        );
        assert_eq!(specs.len(), 2);
        assert!(specs[0].link.ends_with("AdaptiveDPI.lnk"));
        assert_eq!(specs[0].arguments, "");
        assert_eq!(specs[1].arguments, "--uninstall");

        let desktop = desktop_shortcut_spec_in(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            Path::new(r"C:\Users\TestUser\Desktop\AdaptiveDPI.lnk"),
        );
        assert_eq!(desktop.arguments, "");
        assert_eq!(
            desktop.working_directory,
            Path::new(r"C:\Program Files\AdaptiveDPI")
        );

        let encoded = encode_powershell_command(SHORTCUT_PS_SCRIPT);
        assert!(!encoded.is_empty());
        assert!(!SHORTCUT_PS_SCRIPT.contains('\''));
        assert!(SHORTCUT_PS_SCRIPT.contains("$env:ADPI_LNK_PATH"));
    }

    #[test]
    fn known_folder_desktop_resolves_on_windows() {
        let path = desktop_shortcut_path().expect("desktop path via SHGetKnownFolderPath");
        assert!(path.is_absolute());
        assert!(path.ends_with("AdaptiveDPI.lnk"));
    }
}
