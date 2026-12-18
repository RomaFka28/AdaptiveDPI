//! Status window: plain-Russian rendering of `adpi-cli status --json` and a
//! small console menu that starts and stops the service through the same CLI.

use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use adpi_win::installer_windows::system_powershell;
use serde_json::Value;
use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use crate::payload::{
    embedded_payload, extract_and_verify, extract_and_verify_in, SetupError, TempPayload,
};
use crate::{data_root, install_root, service_dir, SetupFailure, CLI_EXE, SERVICE_EXE};

/// Delay between a menu action and the re-rendered status.
const MENU_ACTION_DELAY: Duration = Duration::from_millis(500);
pub(crate) const STATUS_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STATUS_BYTES: usize = 1024 * 1024;
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(10);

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

/// Returns the `adpi-cli` arguments for menu item `[8]` (`diagnose --suite`).
fn diagnose_suite_menu_args() -> &'static [&'static str] {
    &["diagnose", "--suite"]
}

/// Returns the `adpi-cli` arguments for menu item `[9]` (`calibrate --ask-apply`).
fn calibrate_menu_args() -> &'static [&'static str] {
    &["calibrate", "--ask-apply"]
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
    match status_document(cli, Instant::now() + STATUS_TIMEOUT) {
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

pub(crate) fn status_document(cli: &Path, deadline: Instant) -> Option<String> {
    capture_status(Command::new(cli).args(["status", "--json"]), deadline)
}

fn capture_status(command: &mut Command, deadline: Instant) -> Option<String> {
    if Instant::now() >= deadline {
        return None;
    }

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut document = Vec::new();
    let mut buffer = [0; 8192];
    let result = (|| {
        let mut stdout = child.stdout.take()?;
        while Instant::now() < deadline {
            let exit_status = child.try_wait().ok()?;
            let available = pending_stdout_bytes(&stdout).ok()?;
            if available > 0 {
                if available > MAX_STATUS_BYTES - document.len() {
                    return None;
                }
                let count = available.min(buffer.len());
                stdout.read_exact(&mut buffer[..count]).ok()?;
                document.extend_from_slice(&buffer[..count]);
            } else if let Some(exit_status) = exit_status {
                if exit_status.success() && Instant::now() < deadline {
                    return String::from_utf8(document).ok();
                }
                return None;
            } else {
                std::thread::sleep(
                    STATUS_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        None
    })();
    if result.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

// Inspect the pipe without blocking on the child or an inherited write handle.
#[allow(unsafe_code)]
fn pending_stdout_bytes(stdout: &std::process::ChildStdout) -> io::Result<usize> {
    let mut available = 0;
    // SAFETY: stdout owns a live pipe handle, and available is writable.
    let ok = unsafe {
        PeekNamedPipe(
            stdout.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_BROKEN_PIPE as i32) {
            return Err(error);
        }
    }
    Ok(available as usize)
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

    /// Runs `adpi-cli.exe` with inherited stdin/stdout/stderr so live progress
    /// and interactive prompts stay visible.
    fn run_inherited(&self, args: &[&str], label: &str) -> bool {
        match Command::new(&self.path)
            .args(args)
            .stdin(Stdio::inherit())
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
        let _ = self.run_inherited(diagnose_suite_menu_args(), "диагностику сервисов");
    }

    fn run_calibrate_interactive(&self) {
        let _ = self.run_inherited(calibrate_menu_args(), "калибровку");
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
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{
        calibrate_menu_args, capture_status, diagnose_suite_menu_args, parse_menu_choice,
        pipeline_attached, render_main_menu_items, render_status_with_config, sync_root_binaries,
        system_powershell, MenuChoice, MAX_STATUS_BYTES,
    };

    fn status_stub(script: &str) -> Command {
        let mut command = Command::new(system_powershell().expect("system PowerShell").powershell);
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        command
    }

    #[test]
    fn capture_accepts_prompt_status_and_rejects_late_status() {
        let reply = "[Console]::Write('{!pipeline!:!attached!}'.Replace('!', [char]34))";
        let document = capture_status(
            &mut status_stub(reply),
            Instant::now() + Duration::from_secs(10),
        )
        .expect("prompt status");
        assert!(pipeline_attached(&document));

        let started = Instant::now();
        let late_reply = format!("Start-Sleep -Seconds 15; {reply}");
        assert!(capture_status(
            &mut status_stub(&late_reply),
            started + Duration::from_secs(2),
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn capture_rejects_oversized_stdout() {
        let deadline = || Instant::now() + Duration::from_secs(10);
        let reply = format!("[Console]::Write('a' * {MAX_STATUS_BYTES})");
        let document =
            capture_status(&mut status_stub(&reply), deadline()).expect("bounded output");
        assert_eq!(document.len(), MAX_STATUS_BYTES);
        let oversized = format!("[Console]::Write('a' * {})", MAX_STATUS_BYTES + 1);
        assert!(capture_status(&mut status_stub(&oversized), deadline(),).is_none());
    }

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
    fn diagnose_suite_menu_args_uses_diagnose_suite() {
        assert_eq!(diagnose_suite_menu_args(), &["diagnose", "--suite"]);
    }

    #[test]
    fn calibrate_menu_args_uses_single_pass_ask_apply() {
        assert_eq!(calibrate_menu_args(), &["calibrate", "--ask-apply"]);
    }
}
