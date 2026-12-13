//! Start-menu shortcuts and the Windows uninstall registry entry.
//!
//! Everything that leaves the process is built here first: PowerShell command
//! strings and `reg.exe` argument vectors are pure functions with unit tests,
//! and execution only forwards them to a subprocess.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::SetupFailure;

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

/// PowerShell commands that create the Start-menu links.
///
/// One command per link; each uses WScript.Shell.CreateShortcut, so Rust never
/// touches COM itself.
pub fn shortcut_commands(start_menu_dir: &Path, setup_exe: &Path) -> Vec<String> {
    let working_directory = setup_exe.parent().unwrap_or_else(|| Path::new(""));
    [
        (start_menu_dir.join(SHORTCUT_FILES[0]), ""),
        (start_menu_dir.join(SHORTCUT_FILES[1]), "--uninstall"),
    ]
    .into_iter()
    .map(|(link, arguments)| shortcut_command(&link, setup_exe, arguments, working_directory))
    .collect()
}

fn shortcut_command(
    link: &Path,
    target: &Path,
    arguments: &str,
    working_directory: &Path,
) -> String {
    format!(
        "$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut({}); \
         $shortcut.TargetPath = {}; $shortcut.Arguments = {}; \
         $shortcut.WorkingDirectory = {}; $shortcut.Save()",
        ps_quote(&link.display().to_string()),
        ps_quote(&target.display().to_string()),
        ps_quote(arguments),
        ps_quote(&working_directory.display().to_string()),
    )
}

/// Single-quotes a value for PowerShell; embedded quotes are doubled.
fn ps_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// `%ProgramData%\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI`.
pub fn start_menu_dir() -> Result<PathBuf, SetupFailure> {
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

/// Creates both Start-menu links through PowerShell.
pub fn create_shortcuts(start_menu_dir: &Path, setup_exe: &Path) -> Result<(), SetupFailure> {
    fs::create_dir_all(start_menu_dir).map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось создать папку ярлыков {}: {error}",
            start_menu_dir.display()
        ))
    })?;
    for command in shortcut_commands(start_menu_dir, setup_exe) {
        run_powershell(&command)?;
    }
    Ok(())
}

/// Desktop shortcut of the installed copy: `%USERPROFILE%\Desktop\AdaptiveDPI.lnk`.
pub fn desktop_shortcut_path() -> Result<PathBuf, SetupFailure> {
    let profile = std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            SetupFailure::plain("Переменная окружения USERPROFILE не задана.".to_owned())
        })?;
    Ok(PathBuf::from(profile)
        .join("Desktop")
        .join("AdaptiveDPI.lnk"))
}

/// PowerShell command that creates the Desktop shortcut.
///
/// The shortcut carries no arguments, so the installed copy opens the main
/// menu instead of installing or uninstalling anything.
pub fn desktop_shortcut_command(setup_exe: &Path) -> Result<String, SetupFailure> {
    let link = desktop_shortcut_path()?;
    Ok(desktop_shortcut_command_in(setup_exe, &link))
}

/// Pure part of [desktop_shortcut_command] with the link path given.
fn desktop_shortcut_command_in(setup_exe: &Path, link: &Path) -> String {
    let working_directory = setup_exe.parent().unwrap_or_else(|| Path::new(""));
    shortcut_command(link, setup_exe, "", working_directory)
}

/// Creates the Desktop shortcut through PowerShell.
pub fn create_desktop_shortcut(setup_exe: &Path) -> Result<(), SetupFailure> {
    let command = desktop_shortcut_command(setup_exe)?;
    run_powershell(&command)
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

fn run_powershell(command: &str) -> Result<(), SetupFailure> {
    let status = Command::new("powershell")
        .args(["-NoProfile", "-Command", command])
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
    Command::new("reg.exe")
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
        desktop_shortcut_command_in, ps_quote, registry_delete_args, registry_value_args,
        shortcut_commands, uninstall_registry_values, UNINSTALL_KEY,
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
    fn shortcut_commands_use_wscript_shell_create_shortcut() {
        let commands = shortcut_commands(
            Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\AdaptiveDPI"),
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
        );
        assert_eq!(commands.len(), 2);
        assert!(commands[0].contains("WScript.Shell"));
        assert!(commands[0].contains("CreateShortcut('"));
        assert!(commands[0].contains("AdaptiveDPI.lnk"));
        assert!(
            commands[0].contains("TargetPath = 'C:\\Program Files\\AdaptiveDPI\\adpi-setup.exe'")
        );
        assert!(commands[0].contains("Arguments = ''"));
        assert!(!commands[0].contains("--status"));
        assert!(commands[1].contains("Arguments = '--uninstall'"));
    }

    #[test]
    fn desktop_shortcut_targets_setup_with_no_arguments() {
        let command = desktop_shortcut_command_in(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            Path::new(r"C:\Users\TestUser\Desktop\AdaptiveDPI.lnk"),
        );
        assert!(command.contains("CreateShortcut('C:\\Users\\TestUser\\Desktop\\AdaptiveDPI.lnk')"));
        assert!(command.contains("TargetPath = 'C:\\Program Files\\AdaptiveDPI\\adpi-setup.exe'"));
        assert!(command.contains("Arguments = ''"));
        assert!(command.contains("WorkingDirectory = 'C:\\Program Files\\AdaptiveDPI'"));
    }

    #[test]
    fn powershell_quoting_doubles_embedded_quotes() {
        assert_eq!(ps_quote("plain"), "'plain'");
        assert_eq!(ps_quote(r"C:\it's here"), r"'C:\it''s here'");
    }
}
