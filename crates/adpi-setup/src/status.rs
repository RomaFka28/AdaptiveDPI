//! Status window: plain-Russian rendering of `adpi-cli status --json` and a
//! small console menu that starts and stops the service through the same CLI.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use adpi_win::installer_windows::system_powershell;
use serde_json::Value;

use crate::payload::{
    embedded_payload, extract_and_verify, extract_and_verify_in, SetupError, TempPayload,
};
use crate::{data_root, install_root, service_dir, SetupFailure, CLI_EXE, SERVICE_EXE};

/// Delay between a menu action and the re-rendered status.
const MENU_ACTION_DELAY: Duration = Duration::from_millis(500);

/// Renders the machine status document as plain Russian lines.
///
/// Only the user-facing keys are read: `state` (service state), `pipeline`
/// (bypass attached or not) and `applied` (settings installed). Unknown
/// values degrade to neutral Russian wording instead of raw English tokens.
///
/// # Errors
///
/// Returns [SetupError::Io] when `status_json` is not valid JSON.
/// Renders the machine status document together with optional `service.toml`
/// contents so `voice.enabled` and selection mode reflect real settings.
pub fn render_status_with_config(
    status_json: &str,
    service_toml: Option<&str>,
) -> Result<String, SetupError> {
    let value: Value = serde_json::from_str(status_json).map_err(|error| {
        SetupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Некорректный ответ службы: {error}"),
        ))
    })?;
    let state = value.get("state").and_then(Value::as_str).unwrap_or("");
    let pipeline = value.get("pipeline").and_then(Value::as_str).unwrap_or("");
    let applied = value
        .get("applied")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let attached = pipeline == "attached";

    let voice_enabled = value
        .get("voice")
        .and_then(|voice| voice.get("enabled"))
        .and_then(Value::as_bool)
        .or_else(|| service_toml.and_then(parse_voice_enabled_from_toml));

    let auto_switch = value
        .get("selection")
        .and_then(|selection| selection.get("auto_switch"))
        .and_then(Value::as_bool)
        .or_else(|| value.get("auto_switch").and_then(Value::as_bool));

    let version = value
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|ver| !ver.is_empty());

    let mut lines = Vec::new();
    if let Some(version) = version {
        lines.push(format!("Версия службы: {version}"));
    }
    lines.push(format!("Служба: {}", state_text(state)));
    lines.push(format!(
        "Обход: {}",
        if attached {
            "включён"
        } else {
            "выключен"
        }
    ));
    match voice_enabled {
        Some(true) => lines.push("Голос Discord: включён".to_owned()),
        Some(false) => lines.push("Голос Discord: выключен".to_owned()),
        None => lines.push("Голос Discord: неизвестно".to_owned()),
    }
    lines.push(format!(
        "Настройки: {}",
        if applied {
            "применены"
        } else {
            "не применены"
        }
    ));
    let mode_text = match auto_switch {
        Some(true) => "автоматический",
        Some(false) => "ручной",
        None => "неизвестно",
    };
    lines.push(format!("Подбор стратегии: {mode_text}"));
    Ok(lines.join("\n") + "\n")
}

fn parse_voice_enabled_from_toml(raw: &str) -> Option<bool> {
    let doc: toml::Value = toml::from_str(raw).ok()?;
    doc.get("voice")?.get("enabled")?.as_bool()
}

fn state_text(state: &str) -> &'static str {
    match state {
        "running" => "работает",
        "stopped" => "остановлена",
        "paused" => "приостановлена",
        "stopping" => "останавливается",
        _ => "неизвестно",
    }
}

/// Reads the `state` field of a status document.
pub fn service_state(status_json: &str) -> Option<String> {
    let value: Value = serde_json::from_str(status_json).ok()?;
    value.get("state")?.as_str().map(ToOwned::to_owned)
}

/// Returns true when the status document reports an attached bypass pipeline.
pub fn pipeline_attached(status_json: &str) -> bool {
    serde_json::from_str::<Value>(status_json)
        .ok()
        .and_then(|value| {
            value
                .get("pipeline")
                .and_then(Value::as_str)
                .map(|pipeline| pipeline == "attached")
        })
        .unwrap_or(false)
}

/// Clears the console before a redraw.
///
/// The Win32 console clear is used instead of a VT escape sequence:
/// classic conhost prints the escape literally unless VT processing is
/// enabled.
fn clear_screen() {
    adpi_win::service_manager_windows::clear_console();
}

/// Runs the status window: render once, then a menu until the user exits.
///
/// # Errors
///
/// Returns [SetupFailure] when the CLI cannot be located at all; command
/// failures inside the menu are printed and the menu keeps going.
pub fn run_status() -> Result<(), SetupFailure> {
    let source = CliSource::locate()?;
    loop {
        clear_screen();
        println!("AdaptiveDPI v{} — состояние", display_version());
        println!();
        render_once(source.path());
        println!();
        println!("[1] Включить службу");
        println!("[2] Выключить службу");
        println!("[0] Закрыть");
        print!("Выбор: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
        match line.trim() {
            "1" => {
                source.run_action("start");
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            "2" => {
                source.run_action("stop");
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            "0" => return Ok(()),
            _ => {}
        }
    }
}

/// Selection parsed from the main interactive menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MenuChoice {
    Start,
    Stop,
    Restart,
    Update,
    Reinstall,
    OpenSettings,
    Uninstall,
    DiagnoseSuite,
    Calibrate,
    Exit,
}

/// Returns the rendered `[1]..[9]` and `[0]` lines for the main menu.
fn render_main_menu_items() -> &'static str {
    concat!(
        "[1] Включить службу\n",
        "[2] Выключить службу\n",
        "[3] Перезапустить службу\n",
        "[4] Обновить с GitHub\n",
        "[5] Переустановить (из встроенного)\n",
        "[6] Открыть папку настроек\n",
        "[7] Удалить AdaptiveDPI\n",
        "[8] Диагностика сервисов\n",
        "[9] Подобрать стратегии (калибровка)\n",
        "[0] Закрыть\n",
    )
}

/// Parses a main-menu input line into the corresponding [MenuChoice].
fn parse_menu_choice(input: &str) -> Option<MenuChoice> {
    match input.trim() {
        "1" => Some(MenuChoice::Start),
        "2" => Some(MenuChoice::Stop),
        "3" => Some(MenuChoice::Restart),
        "4" => Some(MenuChoice::Update),
        "5" => Some(MenuChoice::Reinstall),
        "6" => Some(MenuChoice::OpenSettings),
        "7" => Some(MenuChoice::Uninstall),
        "8" => Some(MenuChoice::DiagnoseSuite),
        "9" => Some(MenuChoice::Calibrate),
        "0" => Some(MenuChoice::Exit),
        _ => None,
    }
}

/// Returns true when a `[y/N]` confirmation answer means "yes" (`y`/`yes`/`д`/`да`).
fn is_apply_confirmed(input: &str) -> bool {
    matches!(
        input.trim().to_lowercase().as_str(),
        "y" | "yes" | "д" | "да"
    )
}

fn confirm_apply_with_io<R: std::io::BufRead, W: Write>(reader: &mut R, writer: &mut W) -> bool {
    let _ = write!(writer, "Применить найденные стратегии? [y/N]: ");
    let _ = writer.flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => is_apply_confirmed(&line),
    }
}

/// Runs the main menu of the installed copy: status plus the usual actions.
///
/// The menu is the interactive session itself, so it exits on `[0]` without the
/// extra pause the other modes add.
pub fn run_menu() -> Result<(), SetupFailure> {
    let source = CliSource::locate()?;
    loop {
        clear_screen();
        println!("AdaptiveDPI v{} — главное меню", display_version());
        println!();
        render_once(source.path());
        println!();
        print!("{}", render_main_menu_items());
        print!("Выбор: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
        match parse_menu_choice(&line) {
            Some(MenuChoice::Start) => {
                source.run_action("start");
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            Some(MenuChoice::Stop) => {
                source.run_action("stop");
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            Some(MenuChoice::Restart) => {
                source.run_action("stop");
                std::thread::sleep(MENU_ACTION_DELAY);
                source.run_action("start");
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            Some(MenuChoice::Update) => {
                source.run_update();
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            Some(MenuChoice::Reinstall) => return crate::install::run_install(),
            Some(MenuChoice::OpenSettings) => open_settings_folder(),
            Some(MenuChoice::Uninstall) => return crate::uninstall::run_uninstall(),
            Some(MenuChoice::DiagnoseSuite) => {
                source.run_diagnose_suite();
                pause_before_redraw();
            }
            Some(MenuChoice::Calibrate) => {
                source.run_calibrate_interactive();
                pause_before_redraw();
            }
            Some(MenuChoice::Exit) => return Ok(()),
            None => {}
        }
    }
}

fn pause_before_redraw() {
    println!("Нажмите Enter, чтобы продолжить...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// Opens `%ProgramData%\AdaptiveDPI` in Explorer without waiting for it.
fn open_settings_folder() {
    let folder = match crate::data_root() {
        Ok(folder) => folder,
        Err(error) => {
            println!("{error}");
            return;
        }
    };
    let explorer = match system_powershell() {
        Ok(sys) => sys.windows_directory.join("explorer.exe"),
        Err(error) => {
            println!("Не удалось найти explorer.exe: {error}");
            return;
        }
    };
    if let Err(error) = Command::new(&explorer).arg(&folder).spawn() {
        println!("Не удалось открыть папку настроек: {error}");
    }
}

fn read_service_toml() -> Option<String> {
    let path = data_root().ok()?.join("service.toml");
    fs::read_to_string(path).ok()
}

fn read_installed_version_from_json(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let version = value
        .get("version")
        .or_else(|| value.get("product_version"))?
        .as_str()?
        .trim();
    if version.is_empty() {
        None
    } else {
        Some(version.to_owned())
    }
}

fn display_version() -> String {
    let installed = install_root()
        .ok()
        .and_then(|root| fs::read_to_string(root.join("install.json")).ok())
        .and_then(|raw| read_installed_version_from_json(&raw));
    installed.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned())
}

fn render_once(cli: &Path) {
    let service_toml = read_service_toml();
    match status_document(cli) {
        Some(document) => match render_status_with_config(&document, service_toml.as_deref()) {
            Ok(text) => print!("{text}"),
            Err(error) => println!("{error}"),
        },
        None => {
            println!("Служба: остановлена (нет ответа)");
            println!("Обход: выключен");
            if let Some(voice) = service_toml
                .as_deref()
                .and_then(parse_voice_enabled_from_toml)
            {
                println!(
                    "Голос Discord: {}",
                    if voice {
                        "включён"
                    } else {
                        "выключен"
                    }
                );
            }
        }
    }
}

fn status_document(cli: &Path) -> Option<String> {
    let output = Command::new(cli).args(["status", "--json"]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// The CLI the status window drives, kept alive together with its payload.
struct CliSource {
    path: PathBuf,
    _payload: Option<TempPayload>,
}

impl CliSource {
    fn locate() -> Result<Self, SetupFailure> {
        let installed = service_dir()?.join(CLI_EXE);
        if installed.is_file() {
            return Ok(Self {
                path: installed,
                _payload: None,
            });
        }
        let payload = match install_root()
            .ok()
            .and_then(|root| root.parent().map(Path::to_path_buf))
        {
            Some(base) => extract_and_verify_in(embedded_payload(), &base)?,
            None => extract_and_verify(embedded_payload())?,
        };
        let path = payload.dir().join(CLI_EXE);
        if !path.is_file() {
            return Err(SetupFailure::plain(
                "Не найден adpi-cli.exe: AdaptiveDPI не установлен.".to_owned(),
            ));
        }
        Ok(Self {
            path,
            _payload: Some(payload),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn run_action(&self, action: &str) {
        match Command::new(&self.path).arg(action).status() {
            Ok(status) if status.success() => {}
            Ok(status) => {
                println!("Не удалось выполнить действие: служба вернула ошибку ({status}).")
            }
            Err(error) => println!("Не удалось выполнить {action}: {error}"),
        }
    }

    /// Runs `adpi-cli.exe` with inherited stdout/stderr so live progress stays visible.
    fn run_inherited(&self, args: &[&str], label: &str) -> bool {
        match Command::new(&self.path)
            .args(args)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
        {
            Ok(status) if status.success() => true,
            Ok(status) => {
                println!("Не удалось выполнить {label}: служба или CLI вернул ошибку ({status}).");
                false
            }
            Err(error) => {
                println!("Не удалось запустить {label}: {error}");
                false
            }
        }
    }

    fn run_diagnose_suite(&self) {
        let _ = self.run_inherited(&["diagnose", "--suite"], "диагностику сервисов");
    }

    fn run_calibrate_interactive(&self) {
        if !self.run_inherited(&["calibrate"], "калибровку") {
            return;
        }
        let confirmed = {
            let mut stdin = std::io::stdin().lock();
            let mut stdout = std::io::stdout();
            confirm_apply_with_io(&mut stdin, &mut stdout)
        };
        if confirmed {
            let _ = self.run_inherited(&["calibrate", "--apply"], "применение стратегий");
        }
    }

    /// Runs the signed GitHub updater with the install root it needs.
    ///
    /// Output is inherited so the updater's own progress stays visible;
    /// after a successful run the refreshed root binaries are copied over
    /// the package copies this menu drives.
    fn run_update(&self) {
        let install_root = match crate::install_root() {
            Ok(root) => root,
            Err(error) => {
                println!("{error}");
                return;
            }
        };
        match Command::new(&self.path)
            .arg("update")
            .env("ADPI_INSTALL_ROOT", &install_root)
            .status()
        {
            Ok(status) if status.success() => {
                if let Err(error) = sync_root_binaries(&install_root) {
                    println!(
                        "Обновление выполнено, но не удалось обновить копии файлов службы: {error}"
                    );
                }
            }
            Ok(status) => {
                println!(
                    "Не удалось проверить обновления: updater завершился с ошибкой ({status})."
                )
            }
            Err(error) => println!("Не удалось проверить обновления: {error}"),
        }
    }
}

/// Copies the updater-installed root binaries over the package copies the
/// menu runs. Missing root sources are skipped; copy or rename failures are
/// returned to the caller instead of being silently ignored.
fn sync_root_binaries(install_root: &Path) -> Result<(), SetupFailure> {
    let service_dir = install_root.join(crate::SERVICE_SUBDIR);
    for name in [CLI_EXE, SERVICE_EXE] {
        let source = install_root.join(name);
        match fs::symlink_metadata(&source) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось проверить {}: {error}",
                    source.display()
                )));
            }
            Ok(_) => {}
        }
        crate::install::replace_binary_in_dir(install_root, &service_dir, name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    use super::{
        confirm_apply_with_io, is_apply_confirmed, parse_menu_choice, render_main_menu_items,
        render_status_with_config, sync_root_binaries, MenuChoice,
    };

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("adpi-setup-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn render_status_running_plain_russian_lines() {
        let json = r#"{"state":"running","pipeline":"attached","applied":true,"selection":{"auto_switch":true,"domains":[]}}"#;
        let toml = "[voice]\nenabled = true\n";
        let text = render_status_with_config(json, Some(toml)).expect("renders");
        assert!(text.contains("Служба: работает"));
        assert!(text.contains("Обход: включён"));
        assert!(text.contains("Голос Discord: включён"));
        assert!(text.contains("Подбор стратегии: автоматический"));
    }

    #[test]
    fn render_status_reflects_disabled_voice_and_manual_selection() {
        let json = r#"{"state":"running","pipeline":"attached","applied":true,"selection":{"auto_switch":false,"domains":[]}}"#;
        let toml = "[voice]\nenabled = false\n";
        let text = render_status_with_config(json, Some(toml)).expect("renders");
        assert!(text.contains("Голос Discord: выключен"));
        assert!(text.contains("Подбор стратегии: ручной"));
    }

    #[test]
    fn render_status_without_voice_or_selection_does_not_hardcode_enabled() {
        let json = r#"{"state":"running","pipeline":"attached","applied":true}"#;
        let text = render_status_with_config(json, None).expect("renders");
        assert!(text.contains("Голос Discord: неизвестно"));
        assert!(text.contains("Подбор стратегии: неизвестно"));
    }

    #[test]
    fn render_status_stopped_lines() {
        let json = r#"{"state":"stopped","pipeline":"detached","applied":false}"#;
        let text = render_status_with_config(json, None).expect("renders");
        assert!(text.contains("Служба: остановлена"));
        assert!(text.contains("Обход: выключен"));
    }

    #[test]
    fn render_status_refuses_non_json() {
        let error =
            render_status_with_config("service state: running", None).expect_err("text is refused");
        assert!(error.to_string().contains("Некорректный ответ службы"));
    }

    #[test]
    fn sync_root_binaries_replaces_package_copies() {
        let root = scratch("sync-root");
        let service = root.join(crate::SERVICE_SUBDIR);
        fs::create_dir_all(&service).expect("service dir");
        fs::write(root.join(crate::CLI_EXE), b"new cli").expect("root cli");
        fs::write(root.join(crate::SERVICE_EXE), b"new service").expect("root service");
        fs::write(service.join(crate::CLI_EXE), b"old cli").expect("stale cli");
        fs::write(service.join(crate::SERVICE_EXE), b"old service").expect("stale service");
        sync_root_binaries(&root).expect("syncs root binaries");
        assert_eq!(
            fs::read(service.join(crate::CLI_EXE)).expect("cli"),
            b"new cli"
        );
        assert_eq!(
            fs::read(service.join(crate::SERVICE_EXE)).expect("service"),
            b"new service"
        );
        assert!(!service.join(format!("{}.new", crate::CLI_EXE)).exists());
        assert!(!service
            .join(format!("{}.old-{}", crate::CLI_EXE, std::process::id()))
            .exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_root_binaries_keeps_destination_without_a_source() {
        let root = scratch("sync-root-absent");
        let service = root.join(crate::SERVICE_SUBDIR);
        fs::create_dir_all(&service).expect("service dir");
        fs::write(service.join(crate::CLI_EXE), b"old cli").expect("stale cli");
        sync_root_binaries(&root).expect("missing source is skipped");
        assert_eq!(
            fs::read(service.join(crate::CLI_EXE)).expect("cli"),
            b"old cli"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_root_binaries_returns_error_when_replacement_fails() {
        let root = scratch("sync-root-fail");
        let service = root.join(crate::SERVICE_SUBDIR);
        fs::create_dir_all(&service).expect("service dir");
        fs::write(root.join(crate::CLI_EXE), b"new cli").expect("root cli");
        fs::write(service.join(crate::CLI_EXE), b"old cli").expect("existing cli");
        // Block the staging `.new` path with a directory so replacement fails.
        fs::create_dir_all(service.join(format!("{}.new", crate::CLI_EXE)))
            .expect("blocking directory");
        let err = sync_root_binaries(&root).expect_err("replacement failure must be returned");
        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read(service.join(crate::CLI_EXE)).expect("existing cli intact"),
            b"old cli"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn render_status_includes_service_version_when_present() {
        let json = r#"{"version":"1.0.1","state":"running","pipeline":"attached","applied":true}"#;
        let text = render_status_with_config(json, None).expect("renders");
        assert!(text.contains("Версия службы: 1.0.1"));
        assert!(text.contains("Служба: работает"));
    }

    #[test]
    fn installed_version_reads_product_version_from_install_json() {
        let raw_installer =
            r#"{"product_version":"1.0.1","install_root":"C:\\Program Files\\AdaptiveDPI"}"#;
        let raw_updater = r#"{"version":"1.0.2","channel":"stable"}"#;
        assert_eq!(
            super::read_installed_version_from_json(raw_installer).as_deref(),
            Some("1.0.1")
        );
        assert_eq!(
            super::read_installed_version_from_json(raw_updater).as_deref(),
            Some("1.0.2")
        );
        assert_eq!(super::read_installed_version_from_json("{}"), None);
    }

    #[test]
    fn main_menu_renders_new_items_and_preserves_existing_entries() {
        let menu = render_main_menu_items();
        let expected_lines = [
            "[1] Включить службу",
            "[2] Выключить службу",
            "[3] Перезапустить службу",
            "[4] Обновить с GitHub",
            "[5] Переустановить (из встроенного)",
            "[6] Открыть папку настроек",
            "[7] Удалить AdaptiveDPI",
            "[8] Диагностика сервисов",
            "[9] Подобрать стратегии (калибровка)",
            "[0] Закрыть",
        ];
        let actual_lines: Vec<&str> = menu.lines().collect();
        assert_eq!(actual_lines, expected_lines);
    }

    #[test]
    fn parse_menu_choice_handles_diagnose_calibrate_and_invalid_inputs() {
        assert_eq!(parse_menu_choice("1"), Some(MenuChoice::Start));
        assert_eq!(parse_menu_choice("2"), Some(MenuChoice::Stop));
        assert_eq!(parse_menu_choice("3"), Some(MenuChoice::Restart));
        assert_eq!(parse_menu_choice("4"), Some(MenuChoice::Update));
        assert_eq!(parse_menu_choice("5"), Some(MenuChoice::Reinstall));
        assert_eq!(parse_menu_choice("6"), Some(MenuChoice::OpenSettings));
        assert_eq!(parse_menu_choice("7"), Some(MenuChoice::Uninstall));
        assert_eq!(parse_menu_choice("8"), Some(MenuChoice::DiagnoseSuite));
        assert_eq!(
            parse_menu_choice(" 8 \r\n"),
            Some(MenuChoice::DiagnoseSuite)
        );
        assert_eq!(parse_menu_choice("9"), Some(MenuChoice::Calibrate));
        assert_eq!(parse_menu_choice(" 9\n"), Some(MenuChoice::Calibrate));
        assert_eq!(parse_menu_choice("0"), Some(MenuChoice::Exit));

        assert_eq!(parse_menu_choice(""), None);
        assert_eq!(parse_menu_choice("10"), None);
        assert_eq!(parse_menu_choice("-1"), None);
        assert_eq!(parse_menu_choice("diagnose"), None);
    }

    #[test]
    fn is_apply_confirmed_accepts_latin_and_russian_yes_and_rejects_others() {
        for accepted in [
            "y",
            "Y",
            "yes",
            "YES",
            " Yes \r\n",
            "д",
            "Д",
            "да",
            "ДА",
            "Да",
        ] {
            assert!(
                is_apply_confirmed(accepted),
                "expected {accepted:?} to be confirmed"
            );
        }
        for rejected in ["", "   \n", "n", "N", "no", "NO", "н", "нет", "maybe", "1"] {
            assert!(
                !is_apply_confirmed(rejected),
                "expected {rejected:?} to be rejected"
            );
        }
    }

    #[test]
    fn confirm_apply_with_io_prints_prompt_and_reads_without_blocking() {
        let mut out_yes = Vec::new();
        let mut in_yes = Cursor::new(b"y\n".as_slice());
        assert!(confirm_apply_with_io(&mut in_yes, &mut out_yes));
        assert_eq!(
            String::from_utf8(out_yes).expect("utf8 prompt"),
            "Применить найденные стратегии? [y/N]: "
        );

        let mut out_ru = Vec::new();
        let mut in_ru = Cursor::new("Д\r\n".as_bytes());
        assert!(confirm_apply_with_io(&mut in_ru, &mut out_ru));

        let mut out_empty = Vec::new();
        let mut in_empty = Cursor::new(b"\n".as_slice());
        assert!(!confirm_apply_with_io(&mut in_empty, &mut out_empty));

        let mut out_eof = Vec::new();
        let mut in_eof = Cursor::new(b"".as_slice());
        assert!(!confirm_apply_with_io(&mut in_eof, &mut out_eof));
    }
}
