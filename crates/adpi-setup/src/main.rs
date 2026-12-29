//! AdaptiveDPI setup installer.
//!
//! Modes: no arguments installs, `--status` opens the status window,
//! `--uninstall` removes the product, and `--extract-only <dir>` is the hidden
//! smoke mode that only unpacks and verifies the payload. Every mode except
//! extract-only requires administrator rights and relaunches itself through
//! UAC when needed. Interactive modes end with an Enter pause unless
//! `--no-pause` is given.

mod install;
mod payload;
mod shortcuts;
mod status;
mod uninstall;

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adpi_win::service_manager_windows::{relaunch_elevated_detached, WindowsScm};
use adpi_win::{Scm, ServiceControlError};

use payload::{embedded_payload, extract_and_verify, SetupError};

/// Product directory below `%ProgramFiles%` and `%ProgramData%`.
pub(crate) const PRODUCT_DIR: &str = "AdaptiveDPI";
/// Protected package directory below the install root.
pub(crate) const SERVICE_SUBDIR: &str = "service";
/// Name of the installed setup copy.
pub(crate) const SETUP_EXE: &str = "adpi-setup.exe";
/// Name of the embedded CLI.
pub(crate) const CLI_EXE: &str = "adpi-cli.exe";
/// Name of the service binary in the payload and the install root.
pub(crate) const SERVICE_EXE: &str = "adpi-service.exe";
/// Name of the native desktop GUI binary bundled in the payload.
pub(crate) const GUI_EXE: &str = "adpi-gui.exe";

const HELP_TEXT: &str = "AdaptiveDPI setup

Использование:
  adpi-setup                      установить AdaptiveDPI
  adpi-setup (установленная копия) открыть главное меню
  adpi-setup --status             открыть окно статуса
  adpi-setup --uninstall          удалить AdaptiveDPI
  adpi-setup --extract-only <dir>  распаковать payload без установки
  adpi-setup --no-pause           не ждать Enter в конце

--extract-only извлекает встроенный payload, проверяет контрольные суммы по SHA256SUMS.txt и копирует файлы в указанный каталог. Без каталога печатается список файлов payload.
";

/// Failure of one setup mode.
#[derive(Debug)]
pub(crate) enum SetupFailure {
    /// Payload extraction or verification failed.
    Payload(SetupError),
    /// An orchestration step failed with a plain Russian message.
    Plain(String),
}

impl SetupFailure {
    pub(crate) fn plain(message: impl Into<String>) -> Self {
        Self::Plain(message.into())
    }
}

impl From<SetupError> for SetupFailure {
    fn from(error: SetupError) -> Self {
        Self::Payload(error)
    }
}

impl fmt::Display for SetupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Payload(error) => write!(f, "{error}"),
            Self::Plain(message) => f.write_str(message),
        }
    }
}

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Help,
    Install,
    /// Main menu of the installed copy.
    Menu,
    Status,
    Uninstall,
    ExtractOnly(Option<PathBuf>),
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedArgs {
    mode: Mode,
    no_pause: bool,
}

fn parse_cli_args(args: &[String], installed_copy: bool) -> Result<ParsedArgs, String> {
    let mut no_pause = false;
    let mut help = false;
    let mut status = false;
    let mut uninstall = false;
    let mut extract_only = false;
    let mut extract_target: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--help" | "-h" => help = true,
            "--no-pause" => no_pause = true,
            "--status" => status = true,
            "--uninstall" => uninstall = true,
            "--extract-only" => {
                extract_only = true;
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        extract_target = Some(PathBuf::from(next));
                        i += 1;
                    }
                }
            }
            unknown => {
                return Err(format!(
                    "Неизвестный параметр: {unknown}. Запустите с --help для справки."
                ));
            }
        }
        i += 1;
    }

    if help {
        return Ok(ParsedArgs {
            mode: Mode::Help,
            no_pause,
        });
    }

    let mode_count = usize::from(status) + usize::from(uninstall) + usize::from(extract_only);
    if mode_count > 1 {
        return Err("Нельзя совмещать --status, --uninstall и --extract-only.".to_owned());
    }

    let mode = if extract_only {
        Mode::ExtractOnly(extract_target)
    } else if status {
        Mode::Status
    } else if uninstall {
        Mode::Uninstall
    } else if installed_copy {
        Mode::Menu
    } else {
        Mode::Install
    };

    Ok(ParsedArgs { mode, no_pause })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    let parsed = match parse_cli_args(&args, installed_copy_is_running()) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(1);
        }
    };
    let no_pause = parsed.no_pause;

    match parsed.mode {
        Mode::Help => {
            print!("{HELP_TEXT}");
            return ExitCode::SUCCESS;
        }
        Mode::ExtractOnly(target) => {
            return run_extract_only(target.as_deref());
        }
        _ => {}
    }

    // A Start-menu shortcut sets the install root as the working directory.
    // Holding it as CWD keeps the directory busy, so the uninstaller could
    // never remove it. Non-extract modes release it before any relaunch, and
    // the elevated child inherits the released directory.
    let _ = std::env::set_current_dir(std::env::temp_dir());

    let mode = parsed.mode;

    match is_elevated() {
        Ok(true) => {}
        Ok(false) => return relaunch(&args, no_pause),
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    }

    let is_menu = matches!(mode, Mode::Menu);
    let mut gui_launched = false;
    let outcome = match mode {
        Mode::Install => install::run_install(!no_pause).map(|launched| {
            gui_launched = launched;
        }),
        Mode::Menu => status::run_menu(),
        Mode::Status => status::run_status(),
        Mode::Uninstall => uninstall::run_uninstall(),
        Mode::Help | Mode::ExtractOnly(_) => unreachable!(),
    };
    let ok = outcome.is_ok();
    let code = match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    };
    // The menu is its own interactive session, and a successful install that
    // already opened the GUI closes its console automatically. Errors always
    // pause unless `--no-pause` is given.
    if should_pause(no_pause, is_menu, gui_launched, ok) {
        pause_unless_disabled(no_pause);
    }
    code
}

fn should_pause(no_pause: bool, is_menu: bool, gui_launched: bool, ok: bool) -> bool {
    if no_pause {
        return false;
    }
    if !ok {
        return true;
    }
    !is_menu && !gui_launched
}

/// Install root: `%ProgramFiles%\AdaptiveDPI`.
pub(crate) fn install_root() -> Result<PathBuf, SetupFailure> {
    Ok(program_dir("ProgramFiles")?.join(PRODUCT_DIR))
}

/// Setup-owned package directory: `%ProgramFiles%\AdaptiveDPI\service`.
pub(crate) fn service_dir() -> Result<PathBuf, SetupFailure> {
    Ok(install_root()?.join(SERVICE_SUBDIR))
}

/// Installer data root: `%ProgramData%\AdaptiveDPI`.
pub(crate) fn data_root() -> Result<PathBuf, SetupFailure> {
    Ok(program_dir("ProgramData")?.join(PRODUCT_DIR))
}

/// Installed setup copy: `%ProgramFiles%\AdaptiveDPI\adpi-setup.exe`.
fn setup_copy() -> Result<PathBuf, SetupFailure> {
    Ok(install_root()?.join(SETUP_EXE))
}

/// Returns true when `running` is the installed setup copy.
///
/// Both paths are canonicalized when they exist; otherwise they are compared
/// as text, case-insensitively (Windows path semantics).
fn is_installed_copy(running: &Path, installed: &Path) -> bool {
    fn normalize(path: &Path) -> String {
        std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned()
    }
    normalize(running).eq_ignore_ascii_case(&normalize(installed))
}

/// True when this process is the installed copy launched without arguments.
fn installed_copy_is_running() -> bool {
    let Ok(running) = std::env::current_exe() else {
        return false;
    };
    let Ok(installed) = setup_copy() else {
        return false;
    };
    is_installed_copy(&running, &installed)
}

fn program_dir(name: &str) -> Result<PathBuf, SetupFailure> {
    match std::env::var_os(name).filter(|value| !value.is_empty()) {
        Some(value) => Ok(PathBuf::from(value)),
        None => Err(SetupFailure::plain(format!(
            "Переменная окружения {name} не задана."
        ))),
    }
}

/// Checks whether this process is running with administrator rights.
fn is_elevated() -> Result<bool, SetupFailure> {
    let scm = WindowsScm::new().map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось проверить права администратора: {error}"
        ))
    })?;
    scm.is_elevated().map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось проверить права администратора: {error}"
        ))
    })
}

/// Relaunches the setup elevated and exits this copy.
///
/// The child is started detached, so this process returns at once and its
/// console closes: only the elevated child window remains. The parent no
/// longer forwards the child exit code; a quiet uninstall from Settings
/// therefore returns 0 while the elevated child performs the removal.
fn relaunch(args: &[String], no_pause: bool) -> ExitCode {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("Не удалось определить путь установщика: {error}");
            return ExitCode::from(1);
        }
    };
    match relaunch_elevated_detached(&executable, args) {
        // The child owns the only visible console from here on.
        Ok(()) => ExitCode::SUCCESS,
        Err(ServiceControlError::AdminRequired) => {
            eprintln!("Нужны права администратора");
            pause_unless_disabled(no_pause);
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("Не удалось перезапустить установщик с правами администратора: {error}");
            pause_unless_disabled(no_pause);
            ExitCode::from(1)
        }
    }
}

/// Keeps a double-clicked console open so the result stays readable.
fn pause_unless_disabled(no_pause: bool) {
    if no_pause {
        return;
    }
    println!("Нажмите Enter, чтобы закрыть...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

fn run_extract_only(target: Option<&Path>) -> ExitCode {
    let payload = match extract_and_verify(embedded_payload()) {
        Ok(payload) => payload,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    match target {
        Some(dir) => match copy_tree(payload.dir(), dir) {
            Ok(()) => {
                println!("Payload извлечён и проверен успешно.");
                println!("Файлы скопированы в: {}", dir.display());
                print_file_list(payload.dir());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!(
                    "Не удалось скопировать payload в {}: {error}",
                    dir.display()
                );
                print_file_list(payload.dir());
                ExitCode::from(1)
            }
        },
        None => {
            println!("Payload извлечён и проверен успешно.");
            print_file_list(payload.dir());
            ExitCode::SUCCESS
        }
    }
}

fn copy_tree(source: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let destination = target.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else {
            std::fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}

fn print_file_list(root: &Path) {
    fn walk(root: &Path, current: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(current) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if let Ok(relative) = path.strip_prefix(root) {
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort();
    println!("Файлы payload:");
    for file in files {
        println!("  {file}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{is_installed_copy, parse_cli_args, Mode};

    #[test]
    fn installed_copy_matches_ignoring_case() {
        assert!(is_installed_copy(
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
            Path::new(r"c:\program files\adaptivedpi\ADPI-SETUP.EXE"),
        ));
    }

    #[test]
    fn downloaded_copy_is_not_the_installed_copy() {
        assert!(!is_installed_copy(
            Path::new(r"C:\Users\TestUser\Desktop\AdaptiveDPI-Setup.exe"),
            Path::new(r"C:\Program Files\AdaptiveDPI\adpi-setup.exe"),
        ));
    }

    #[test]
    fn parse_cli_args_rejects_unknown_and_conflicting_flags() {
        let err =
            parse_cli_args(&["--unknown".to_owned()], false).expect_err("unknown flag must fail");
        assert!(err.contains("--unknown"));

        let err = parse_cli_args(&["extra".to_owned()], false)
            .expect_err("unexpected positional argument must fail");
        assert!(err.contains("extra"));

        let err = parse_cli_args(&["--status".to_owned(), "--uninstall".to_owned()], false)
            .expect_err("conflicting modes must fail");
        assert!(err.contains("Нельзя совмещать"));

        let parsed = parse_cli_args(
            &[
                "--extract-only".to_owned(),
                "out".to_owned(),
                "--no-pause".to_owned(),
            ],
            false,
        )
        .expect("extract-only with target parses");
        assert_eq!(parsed.mode, Mode::ExtractOnly(Some(PathBuf::from("out"))));
        assert!(parsed.no_pause);
    }

    #[test]
    fn should_pause_closes_console_only_after_successful_gui_launch_or_menu() {
        assert!(!super::should_pause(false, false, true, true));
        assert!(super::should_pause(false, false, false, true));
        assert!(!super::should_pause(false, true, false, true));
        assert!(super::should_pause(false, false, true, false));
        assert!(super::should_pause(false, true, false, false));
        assert!(!super::should_pause(true, false, false, false));
        assert!(!super::should_pause(true, false, false, true));
    }
}
