//! Status window: plain-Russian rendering of `adpi-cli status --json` and a
//! small console menu that starts and stops the service through the same CLI.

use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use adpi_config::{
    migrate_service_toml, validate_local_config_path, ConfigBundle, ConfigStore,
    ConfigVersionProvider, DirectoryLock, FileConfigStore, SystemClock, ACTIVE_FILE_NAME,
    LOCK_FILE_NAME, SERVICE_FILE,
};
use adpi_ipc::readiness::ServiceReadiness;
use adpi_win::installer_windows::system_powershell;
use adpi_win::service_manager::{
    ServiceControl, ServiceControlError, ServiceState, SERVICE_WAIT_TIMEOUT,
};
use adpi_win::service_manager_windows::WindowsScm;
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
        match pipeline {
            "attached" => "включён",
            "detached" | "not_attached" | "control_only" | "stopped" | "failed" | "closing"
            | "starting" => "выключен",
            _ => "неизвестно",
        }
    ));
    if value.get("fatal").and_then(Value::as_bool) == Some(true) {
        lines.push("Служба сообщила о критической ошибке".to_owned());
    }
    let dns_fallback = match value.get("dns_fallback").and_then(Value::as_str) {
        Some("no-observation-source") => "источник наблюдений отсутствует",
        _ => "статус неизвестен",
    };
    lines.push(format!("Резервный DNS: {dns_fallback}"));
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
#[cfg(test)]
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
        println!("AdaptiveDPI {} — состояние", display_version());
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
    Settings,
    Exit,
}

/// Returns the rendered `[1]..[9]`, `[S]` and `[0]` lines for the main menu.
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
        "[S] Настройки\n",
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
        "s" | "S" => Some(MenuChoice::Settings),
        "0" => Some(MenuChoice::Exit),
        _ => None,
    }
}

/// Selection parsed from the `[S] Настройки` submenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingsChoice {
    ToggleAutostart,
    ToggleVoice,
    ApplyDomains,
    Back,
}

/// Returns the rendered `[1]..[3]` and `[0]` lines for the settings submenu.
fn render_settings_menu_items(
    autostart_enabled: Option<bool>,
    voice_enabled: Option<bool>,
) -> String {
    let autostart_state = match autostart_enabled {
        Some(true) => "включён (Delayed Auto-Start)",
        Some(false) => "выключен (Demand)",
        None => "неизвестно",
    };
    let voice_state = match voice_enabled {
        Some(true) => "включён",
        Some(false) => "выключен",
        None => "неизвестно",
    };
    format!(
        "[1] Автозапуск с Windows: {autostart_state}\n\
         [2] Голосовой/игровой UDP-контур ([voice]): {voice_state}\n\
         [3] Применить пользовательские домены\n\
         [0] Назад\n"
    )
}

/// Parses a settings-submenu input line into the corresponding [SettingsChoice].
fn parse_settings_choice(input: &str) -> Option<SettingsChoice> {
    match input.trim() {
        "1" => Some(SettingsChoice::ToggleAutostart),
        "2" => Some(SettingsChoice::ToggleVoice),
        "3" => Some(SettingsChoice::ApplyDomains),
        "0" => Some(SettingsChoice::Back),
        _ => None,
    }
}

fn parse_autostart_enabled_from_json(raw: &str) -> Option<bool> {
    let value: Value = serde_json::from_str(raw).ok()?;
    value.get("enabled")?.as_bool()
}

fn setup_invalid_data(message: impl Into<String>) -> SetupError {
    SetupError::Io(io::Error::new(io::ErrorKind::InvalidData, message.into()))
}

/// Checks the 4-way `[filter]` / `[voice]` invariant matching
/// `adpi-config::validate::{validate_quic, validate_voice}`.
fn validate_voice_toml_invariants(doc: &toml::Value) -> Result<(), SetupError> {
    let root = doc
        .as_table()
        .ok_or_else(|| setup_invalid_data("service.toml должен быть TOML-таблицей"))?;
    let filter = root
        .get("filter")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| setup_invalid_data("В service.toml отсутствует секция [filter]"))?;

    let ipv4 = filter
        .get("ipv4")
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);
    let ipv6 = filter
        .get("ipv6")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    let udp = filter
        .get("udp")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    let quic = filter
        .get("quic")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);

    let voice = root.get("voice").and_then(toml::Value::as_table);
    let voice_enabled = voice
        .and_then(|table| table.get("enabled"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);

    if udp && !quic && !voice_enabled {
        return Err(setup_invalid_data(
            "filter.udp = true требует filter.quic = true или voice.enabled = true",
        ));
    }
    if quic && !udp {
        return Err(setup_invalid_data(
            "filter.quic = true требует filter.udp = true",
        ));
    }
    if voice_enabled && !udp {
        return Err(setup_invalid_data(
            "voice.enabled = true требует filter.udp = true",
        ));
    }
    if voice_enabled && (!ipv4 || ipv6) {
        return Err(setup_invalid_data(
            "voice.enabled = true требует IPv4-only захват (ipv4 = true, ipv6 = false)",
        ));
    }
    if voice_enabled {
        let fake = voice
            .and_then(|table| table.get("fake"))
            .and_then(toml::Value::as_table)
            .ok_or_else(|| {
                setup_invalid_data("voice.enabled = true требует секцию [voice.fake]")
            })?;
        let ttl = fake
            .get("ttl")
            .and_then(toml::Value::as_integer)
            .ok_or_else(|| setup_invalid_data("В [voice.fake] отсутствует целочисленный ttl"))?;
        let repeats = fake
            .get("repeats")
            .and_then(toml::Value::as_integer)
            .ok_or_else(|| {
                setup_invalid_data("В [voice.fake] отсутствует целочисленный repeats")
            })?;
        if !(0..=255).contains(&ttl) {
            return Err(setup_invalid_data(
                "voice.fake.ttl вне допустимого диапазона (0..=255)",
            ));
        }
        if !(1..=8).contains(&repeats) {
            return Err(setup_invalid_data(
                "voice.fake.repeats вне допустимого диапазона (1..=8)",
            ));
        }
    }
    Ok(())
}

/// Toggles the `[voice]` UDP contour inside `service.toml` while preserving the
/// 4-way `[filter]` / `[voice]` invariant enforced by `adpi-config`.
pub(crate) fn toggle_voice_in_service_toml(raw: &str, enable: bool) -> Result<String, SetupError> {
    let mut doc: toml::Value = toml::from_str(raw)
        .map_err(|error| setup_invalid_data(format!("Некорректный service.toml: {error}")))?;
    let root = doc
        .as_table_mut()
        .ok_or_else(|| setup_invalid_data("service.toml должен быть TOML-таблицей"))?;

    let quic_enabled = {
        let filter = root
            .get_mut("filter")
            .and_then(toml::Value::as_table_mut)
            .ok_or_else(|| setup_invalid_data("В service.toml отсутствует секция [filter]"))?;
        let ipv4 = filter
            .get("ipv4")
            .and_then(toml::Value::as_bool)
            .unwrap_or(true);
        let ipv6 = filter
            .get("ipv6")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        if enable && (!ipv4 || ipv6) {
            return Err(setup_invalid_data(
                "Нельзя включить [voice]: требуется IPv4-only захват (ipv4 = true, ipv6 = false)",
            ));
        }
        match filter.get("quic") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| setup_invalid_data("filter.quic должен быть булевым"))?,
        }
    };

    if enable {
        if let Some(filter) = root.get_mut("filter").and_then(toml::Value::as_table_mut) {
            filter.insert("udp".to_owned(), toml::Value::Boolean(true));
        }
        let voice = root
            .entry("voice".to_owned())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| setup_invalid_data("Секция [voice] должна быть таблицей"))?;
        voice.insert("enabled".to_owned(), toml::Value::Boolean(true));
        let mut fake = toml::map::Map::new();
        fake.insert("ttl".to_owned(), toml::Value::Integer(0));
        fake.insert("repeats".to_owned(), toml::Value::Integer(6));
        voice.insert("fake".to_owned(), toml::Value::Table(fake));
    } else {
        let voice = root
            .entry("voice".to_owned())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| setup_invalid_data("Секция [voice] должна быть таблицей"))?;
        voice.insert("enabled".to_owned(), toml::Value::Boolean(false));
        voice.remove("fake");
        if !quic_enabled {
            if let Some(filter) = root.get_mut("filter").and_then(toml::Value::as_table_mut) {
                filter.insert("udp".to_owned(), toml::Value::Boolean(false));
            }
        }
    }

    validate_voice_toml_invariants(&doc)?;
    let serialized = toml::to_string_pretty(&doc).map_err(|error| {
        setup_invalid_data(format!("Не удалось сериализовать service.toml: {error}"))
    })?;
    let reparsed: toml::Value = toml::from_str(&serialized).map_err(|error| {
        setup_invalid_data(format!("Повторный разбор service.toml не удался: {error}"))
    })?;
    validate_voice_toml_invariants(&reparsed)?;
    Ok(serialized)
}

/// Atomically writes `content` to `path` via a temp file and rename in the same directory.
fn write_file_atomic(path: &Path, content: &str) -> Result<(), SetupError> {
    let parent = path
        .parent()
        .ok_or_else(|| setup_invalid_data("Не удалось определить каталог service.toml"))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("service.toml");
    let tmp_path = parent.join(format!("{file_name}.tmp-{}", std::process::id()));
    let write_result = (|| -> io::Result<()> {
        let mut file = fs::File::create_new(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        if error.kind() != io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(SetupError::Io(error));
    }
    Ok(())
}

/// Returns the `adpi-cli` arguments for menu item `[8]` (`diagnose --suite`).
fn diagnose_suite_menu_args() -> &'static [&'static str] {
    &["diagnose", "--suite"]
}

/// Outcome of ensuring the AdaptiveDPI service is running before calibration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CalibratePreflight {
    Ready,
    StartedAndReady,
    StartFailed,
    StillUnreachable,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readiness {
    Ready,
    Stopped,
    Starting,
    Unavailable,
}

fn scm_state() -> Result<ServiceState, String> {
    let scm = WindowsScm::new().map_err(|error| error.to_string())?;
    ServiceControl::new(&scm)
        .status()
        .map_err(|error| error.to_string())
}

fn scm_description(state: Result<ServiceState, String>) -> String {
    match state {
        Ok(ServiceState::NotInstalled) => "не установлена".to_owned(),
        Ok(ServiceState::Stopped) => "остановлена".to_owned(),
        Ok(ServiceState::Running) => "работает".to_owned(),
        Ok(ServiceState::StartPending) => "запускается".to_owned(),
        Ok(ServiceState::StopPending) => "останавливается".to_owned(),
        Ok(ServiceState::Paused) => "приостановлена".to_owned(),
        Ok(ServiceState::PausePending) => "приостанавливается".to_owned(),
        Ok(ServiceState::ContinuePending) => "возобновляется".to_owned(),
        Err(error) => format!("неизвестно ({error})"),
    }
}

fn classify_readiness(state: ServiceState, document: &str) -> Readiness {
    match state {
        ServiceState::Stopped => Readiness::Stopped,
        ServiceState::StartPending | ServiceState::ContinuePending => Readiness::Starting,
        ServiceState::Running => match serde_json::from_str::<ServiceReadiness>(document) {
            Ok(status) if status.is_ready() => Readiness::Ready,
            _ => Readiness::Unavailable,
        },
        _ => Readiness::Unavailable,
    }
}

fn probe_readiness(cli: &Path, deadline: Instant) -> Readiness {
    match scm_state() {
        Ok(ServiceState::Running) => status_result(cli, deadline)
            .map_or(Readiness::Unavailable, |document| {
                classify_readiness(ServiceState::Running, &document)
            }),
        Ok(state) => classify_readiness(state, ""),
        Err(_) => Readiness::Unavailable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestartMode {
    Explicit,
    Automatic,
}

#[derive(Debug, PartialEq, Eq)]
enum RestartError {
    Skipped,
    StopFailed,
    StopTimeout,
    StartFailed,
    NotReady,
}

fn restart_and_verify(
    mode: RestartMode,
    state: Result<ServiceState, String>,
    stop: impl FnOnce(RestartMode) -> Result<ServiceState, ServiceControlError>,
    start: impl FnOnce() -> bool,
    wait_ready: impl FnOnce() -> bool,
) -> Result<(), RestartError> {
    let state = state.map_err(|_| RestartError::StopFailed)?;
    if mode == RestartMode::Automatic && state != ServiceState::Running {
        return Err(RestartError::Skipped);
    }
    if state != ServiceState::Stopped {
        match stop(mode) {
            Ok(ServiceState::Stopped) => {}
            Err(ServiceControlError::StopTimeout(_)) => return Err(RestartError::StopTimeout),
            _ => return Err(RestartError::StopFailed),
        }
    }
    if !start() {
        return Err(RestartError::StartFailed);
    }
    if !wait_ready() {
        return Err(RestartError::NotReady);
    }
    Ok(())
}

fn wait_until_ready(
    timeout: Duration,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
    mut ready: impl FnMut(Instant) -> bool,
) -> bool {
    let deadline = now() + timeout;
    loop {
        let current = now();
        if current >= deadline {
            return false;
        }
        if ready((current + STATUS_TIMEOUT).min(deadline)) {
            return now() < deadline;
        }
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return false;
        }
        sleep(Duration::from_millis(200).min(remaining));
    }
}

fn ensure_service_ready<FCheck, FStart, FWait>(
    mut is_running: FCheck,
    mut start_service: FStart,
    mut wait_until_ready: FWait,
) -> CalibratePreflight
where
    FCheck: FnMut() -> Readiness,
    FStart: FnMut() -> bool,
    FWait: FnMut() -> bool,
{
    match is_running() {
        Readiness::Ready => return CalibratePreflight::Ready,
        Readiness::Unavailable => return CalibratePreflight::Unavailable,
        Readiness::Starting => {
            return if wait_until_ready() {
                CalibratePreflight::Ready
            } else {
                CalibratePreflight::StillUnreachable
            };
        }
        Readiness::Stopped => {
            if !start_service() {
                return CalibratePreflight::StartFailed;
            }
        }
    }
    if wait_until_ready() {
        CalibratePreflight::StartedAndReady
    } else {
        CalibratePreflight::StillUnreachable
    }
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
        println!("AdaptiveDPI {} — главное меню", display_version());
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
                source.restart(RestartMode::Explicit);
                pause_before_redraw();
            }
            Some(MenuChoice::Update) => {
                source.run_update();
                std::thread::sleep(MENU_ACTION_DELAY);
                pause_before_redraw();
            }
            Some(MenuChoice::Reinstall) => return crate::install::run_install(false).map(|_| ()),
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
            Some(MenuChoice::Settings) => run_settings_menu(&source),
            Some(MenuChoice::Exit) => return Ok(()),
            None => {}
        }
    }
}

fn query_autostart_enabled(cli: &Path) -> Option<bool> {
    let raw = capture_status_result(
        Command::new(cli).args(["autostart", "status", "--json"]),
        Instant::now() + STATUS_TIMEOUT,
    )
    .ok()?;
    parse_autostart_enabled_from_json(&raw)
}

fn run_settings_menu(source: &CliSource) {
    loop {
        clear_screen();
        println!("AdaptiveDPI {} — настройки", display_version());
        println!();
        let autostart_enabled = query_autostart_enabled(source.path());
        let service_toml = read_service_toml();
        let voice_enabled = service_toml
            .as_deref()
            .and_then(parse_voice_enabled_from_toml);
        print!(
            "{}",
            render_settings_menu_items(autostart_enabled, voice_enabled)
        );
        print!("Выбор: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        match parse_settings_choice(&line) {
            Some(SettingsChoice::ToggleAutostart) => {
                let target = if autostart_enabled == Some(true) {
                    "disable"
                } else {
                    "enable"
                };
                let _ = source.run_inherited(&["autostart", target], "изменение автозапуска");
                pause_before_redraw();
            }
            Some(SettingsChoice::ToggleVoice) => {
                let enable = voice_enabled != Some(true);
                let data_dir = match data_root() {
                    Ok(dir) => dir,
                    Err(error) => {
                        println!("{error}");
                        pause_before_redraw();
                        continue;
                    }
                };
                let Some(raw) = service_toml else {
                    println!("Не удалось прочитать service.toml.");
                    pause_before_redraw();
                    continue;
                };
                let updated = match toggle_voice_in_service_toml(&raw, enable) {
                    Ok(updated) => updated,
                    Err(error) => {
                        println!("Не удалось обновить [voice]: {error}");
                        pause_before_redraw();
                        continue;
                    }
                };
                source.apply_settings(&data_dir, Some((&raw, &updated)));
                pause_before_redraw();
            }
            Some(SettingsChoice::ApplyDomains) => {
                let data_dir = match data_root() {
                    Ok(dir) => dir,
                    Err(error) => {
                        println!("{error}");
                        pause_before_redraw();
                        continue;
                    }
                };
                source.apply_settings(&data_dir, None);
                pause_before_redraw();
            }
            Some(SettingsChoice::Back) => return,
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

#[derive(Debug, PartialEq, Eq)]
enum ConfigOutcome {
    Active,
    Offline,
    Restored,
    Restarted,
}

fn apply_config(cli: &Path, dir: &Path, version: Option<u64>) -> Option<Value> {
    let mut command = Command::new(cli);
    command.args(["config", "apply"]).arg(dir).arg("--json");
    // The CLI's stopped-service path only supports unconditional apply.
    if let Some(version) = version {
        command.arg("--expected-version").arg(version.to_string());
    }
    let output = command.stdin(Stdio::null()).output().ok()?;
    let bytes = if output.status.success() {
        output.stdout
    } else {
        output.stderr
    };
    let reply: Value = serde_json::from_slice(&bytes).ok()?;
    (output.status.success() || reply["status"] == "error").then_some(reply)
}

fn config_store(dir: &Path) -> Result<FileConfigStore, SetupError> {
    FileConfigStore::open(dir, std::sync::Arc::new(SystemClock::new()))
        .map_err(|error| setup_invalid_data(format!("Не удалось проверить active.toml: {error}")))
}

fn config_lock(dir: &Path) -> Result<DirectoryLock, SetupError> {
    for file in [LOCK_FILE_NAME, ACTIVE_FILE_NAME, SERVICE_FILE] {
        validate_local_config_path(&dir.join(file))
            .map_err(|error| setup_invalid_data(error.to_string()))?;
    }
    DirectoryLock::acquire(dir).map_err(|error| setup_invalid_data(error.to_string()))
}

fn config_snapshot(dir: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(dir.join(ACTIVE_FILE_NAME)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn apply_config_change(
    dir: &Path,
    voice: Option<(&str, &str)>,
    mut status: impl FnMut(Instant) -> Option<Value>,
    stopped: impl FnOnce() -> bool,
    apply: impl FnOnce(Option<u64>) -> Option<Value>,
    restart: impl FnOnce() -> bool,
) -> Result<ConfigOutcome, SetupError> {
    let before = status(Instant::now() + STATUS_TIMEOUT).unwrap_or_default();
    let offline = before.is_null() && stopped();
    let path = dir.join(SERVICE_FILE);
    let (version, baseline, bundle, target) = {
        let _lock = config_lock(dir)?;
        let store = config_store(dir)?;
        let version = store.current_version().get();
        let stale_voice = match voice {
            Some((raw, _)) => fs::read(&path)? != raw.as_bytes(),
            None => false,
        };
        if (!offline && before["config"]["persisted_version"] != version) || stale_voice {
            return Err(setup_invalid_data(
                "Конфигурация изменилась. Обновите меню настроек.",
            ));
        }
        let mut bundle =
            ConfigBundle::load(dir).map_err(|error| setup_invalid_data(error.to_string()))?;
        if let Some((_, updated)) = voice {
            (bundle.service, _) = migrate_service_toml(updated)
                .map_err(|error| setup_invalid_data(error.to_string()))?;
            bundle.service.resolve_learning();
        }
        let baseline = config_snapshot(dir)?;
        // Offline apply opens a fresh store from our updated source when active.toml
        // is absent. Its first reload persists that same bundle at the initial version.
        let target = if (offline && baseline.is_none()) || store.current().as_ref() == &bundle {
            version
        } else {
            version
                .checked_add(1)
                .ok_or_else(|| setup_invalid_data("Исчерпан диапазон версий конфигурации."))?
        };
        if let Some((_, updated)) = voice.filter(|(raw, updated)| raw != updated) {
            write_file_atomic(&path, updated)?;
        }
        (version, baseline, bundle, target)
    };

    // Never hold the writer lock across IPC: the service acquires it during apply.
    let reply = apply((!offline).then_some(version)).unwrap_or_default();
    let deadline = Instant::now() + STATUS_TIMEOUT;
    let after = (!offline).then(|| status(deadline)).flatten();
    let config = &after.as_ref().unwrap_or(&Value::Null)["config"];
    if let Some((raw, updated)) = voice {
        let _lock = config_lock(dir)?;
        if fs::read(&path)? != updated.as_bytes() {
            return Err(setup_invalid_data(
                "Изменения service.toml другого процесса сохранены. Проверьте настройки UDP.",
            ));
        }
        let current = config_snapshot(dir)?;
        // A missing reply or an unchanged version alone cannot rule out a late commit.
        if matches!(
            reply["code"].as_str(),
            Some(
                "calibration_busy"
                    | "test_override_busy"
                    | "invalid_config"
                    | "config_unreadable"
                    | "config_locked"
                    | "config_stale"
                    | "config_apply_unavailable"
                    | "config_generation_conflict"
                    | "access_denied"
                    | "invalid_request"
                    | "unknown_command"
                    | "version_mismatch"
            )
        ) && reply["status"] == "error"
            && config["persisted_version"] == version
            && config["state"] == "active"
            && config["active_version"] == version
            && current == baseline
        {
            write_file_atomic(&path, raw)?;
            return Ok(ConfigOutcome::Restored);
        }
    }
    // Online apply_prepared skips the first snapshot for an unchanged candidate.
    let require_snapshot = offline || baseline.is_some() || target != version;
    let verify = || verify_config(dir, target, Some(&bundle), require_snapshot);
    if offline {
        verify()?;
        if reply["scope"] == "offline" && reply["new_version"] == target {
            return Ok(ConfigOutcome::Offline);
        }
        return Err(unconfirmed_config());
    }
    let mut first = Some(after);
    confirm_config(
        &before,
        target,
        target != version
            && reply["new_version"] == target
            && reply["persisted_version"] == target
            && reply["state"] == "requires_restart"
            && reply["restart_required"] == true,
        deadline,
        |until| first.take().unwrap_or_else(|| status(until)),
        verify,
        restart,
    )
}

fn unconfirmed_config() -> SetupError {
    setup_invalid_data(
        "Не удалось подтвердить применение конфигурации. Проверьте состояние службы.",
    )
}

fn verify_config(
    dir: &Path,
    target: u64,
    expected: Option<&ConfigBundle>,
    require_snapshot: bool,
) -> Result<(), SetupError> {
    let _lock = config_lock(dir)?;
    let store = config_store(dir)?;
    let source = ConfigBundle::load(dir).map_err(|error| setup_invalid_data(error.to_string()))?;
    if (require_snapshot && !dir.join(ACTIVE_FILE_NAME).is_file())
        || store.current_version().get() != target
        || store.current().as_ref() != &source
        || expected.is_some_and(|bundle| bundle != &source)
    {
        return Err(setup_invalid_data(
            "Конфигурация изменилась. Обновите меню настроек.",
        ));
    }
    Ok(())
}

fn supports_calibration_result(command: &mut Command) -> bool {
    capture_status_result(command, Instant::now() + STATUS_TIMEOUT)
        .is_ok_and(|reply| reply.trim() == "calibration-result-v1")
}

fn calibration_restart_allowed(
    preflight: CalibratePreflight,
    before: &Value,
    summary: &Value,
    target: u64,
) -> bool {
    preflight == CalibratePreflight::Ready
        && before["config"]["persisted_version"]
            .as_u64()
            .and_then(|old| old.checked_add(1))
            == Some(target)
        && summary["saved"] == true
        && summary["state"] == "requires_restart"
        && summary["restart_required"] == true
}

fn allows_restart(status: &Value) -> bool {
    status["paused"] == false && status["calibration_active"] == false && service_ready(status)
}

fn service_ready(status: &Value) -> bool {
    serde_json::from_value::<ServiceReadiness>(status.clone()).is_ok_and(|ready| ready.is_ready())
}

fn confirm_config(
    before: &Value,
    target: u64,
    may_restart: bool,
    mut deadline: Instant,
    mut status: impl FnMut(Instant) -> Option<Value>,
    verify: impl Fn() -> Result<(), SetupError>,
    restart: impl FnOnce() -> bool,
) -> Result<ConfigOutcome, SetupError> {
    let mut restart = Some(restart);
    let mut rechecking = false;
    while Instant::now() < deadline {
        let current = status(deadline).ok_or_else(unconfirmed_config)?;
        let config = &current["config"];
        if config["persisted_version"] != target || Instant::now() >= deadline {
            return Err(unconfirmed_config());
        }
        match config["state"].as_str() {
            Some("active")
                if config["active_version"] == target
                    && config["restart_required"] == false
                    && service_ready(&current) =>
            {
                verify()?;
                return Ok(if restart.is_some() {
                    ConfigOutcome::Active
                } else {
                    ConfigOutcome::Restarted
                });
            }
            Some("pending") if config["restart_required"] == false => {
                rechecking = false;
                std::thread::sleep(
                    Duration::from_millis(100)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Some("requires_restart")
                if config["restart_required"] == true
                    && may_restart
                    && allows_restart(before)
                    && allows_restart(&current) =>
            {
                if restart.is_none() {
                    return Err(unconfirmed_config());
                }
                verify()?;
                if !rechecking {
                    rechecking = true;
                    continue;
                }
                let restart_once = restart.take().ok_or_else(unconfirmed_config)?;
                if Instant::now() >= deadline || !restart_once() {
                    return Err(unconfirmed_config());
                }
                deadline = Instant::now() + STATUS_TIMEOUT;
            }
            Some("failed") => {
                return Err(setup_invalid_data(
                    "Настройки сохранены, но службе не удалось их применить.",
                ))
            }
            _ => return Err(unconfirmed_config()),
        }
    }
    Err(unconfirmed_config())
}

fn read_service_toml() -> Option<String> {
    let path = data_root().ok()?.join("service.toml");
    fs::read_to_string(path).ok()
}

fn display_version() -> String {
    let (Ok(root), Ok(data)) = (install_root(), data_root()) else {
        return "(версия установки неизвестна)".to_owned();
    };
    display_version_at(&root, &data)
}

fn display_version_at(root: &Path, data: &Path) -> String {
    use adpi_win::installer::{read_installation_version, InstallationVersion};

    match read_installation_version(root, Some(data)) {
        Ok(Some(InstallationVersion::Managed([a, b, c]))) => format!("v{a}.{b}.{c}"),
        Ok(Some(InstallationVersion::Legacy([a, b, c]))) => {
            format!("v{a}.{b}.{c} (прежняя запись)")
        }
        Ok(None) => "(версия установки неизвестна)".to_owned(),
        Err(_) => "(требуется восстановление записи установки)".to_owned(),
    }
}

fn render_once(cli: &Path) {
    let service_toml = read_service_toml();
    println!("Служба (SCM): {}", scm_description(scm_state()));
    match status_result(cli, Instant::now() + STATUS_TIMEOUT) {
        Ok(document) => match render_status_with_config(&document, service_toml.as_deref()) {
            Ok(text) => print!("{text}"),
            Err(error) => println!("{error}"),
        },
        Err(error) => {
            println!("Ответ IPC недоступен: {error}");
            println!("Обход: неизвестно");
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
    status_result(cli, deadline).ok()
}

fn status_result(cli: &Path, deadline: Instant) -> Result<String, String> {
    capture_status_result(Command::new(cli).args(["status", "--json"]), deadline)
}

#[cfg(test)]
fn capture_status(command: &mut Command, deadline: Instant) -> Option<String> {
    capture_status_result(command, deadline).ok()
}

fn capture_status_result(command: &mut Command, deadline: Instant) -> Result<String, String> {
    if Instant::now() >= deadline {
        return Err("истёк срок ожидания".to_owned());
    }

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("не удалось запустить CLI: {error}"))?;
    let mut document = Vec::new();
    let mut buffer = [0; 8192];
    let result = (|| {
        let mut stdout = child.stdout.take().ok_or("stdout недоступен")?;
        while Instant::now() < deadline {
            let exit_status = child
                .try_wait()
                .map_err(|error| format!("ошибка ожидания CLI: {error}"))?;
            let available = pending_stdout_bytes(&stdout)
                .map_err(|error| format!("ошибка чтения stdout: {error}"))?;
            if available > 0 {
                if available > MAX_STATUS_BYTES - document.len() {
                    return Err("ответ превышает допустимый размер".to_owned());
                }
                let count = available.min(buffer.len());
                stdout
                    .read_exact(&mut buffer[..count])
                    .map_err(|error| format!("ошибка чтения stdout: {error}"))?;
                document.extend_from_slice(&buffer[..count]);
            } else if let Some(exit_status) = exit_status {
                if exit_status.success() && Instant::now() < deadline {
                    return String::from_utf8(document)
                        .map_err(|error| format!("некорректный UTF-8: {error}"));
                }
                return Err(format!("CLI завершился с кодом {exit_status}"));
            } else {
                std::thread::sleep(
                    STATUS_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        Err("истёк срок ожидания IPC".to_owned())
    })();
    if result.is_err() {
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

    fn run_action(&self, action: &str) -> bool {
        match Command::new(&self.path).arg(action).status() {
            Ok(status) if status.success() => true,
            Ok(status) => {
                println!("Не удалось выполнить действие: служба вернула ошибку ({status}).");
                false
            }
            Err(error) => {
                println!("Не удалось выполнить {action}: {error}");
                false
            }
        }
    }

    fn stop_for_restart(
        mode: RestartMode,
        scm: &dyn adpi_win::service_manager::Scm,
    ) -> Result<ServiceState, ServiceControlError> {
        let control = ServiceControl::new(scm);
        match mode {
            RestartMode::Automatic => control.stop_running_for_restart(SERVICE_WAIT_TIMEOUT),
            RestartMode::Explicit => control.stop(SERVICE_WAIT_TIMEOUT),
        }
    }

    fn restart(&self, mode: RestartMode) -> bool {
        let result = restart_and_verify(
            mode,
            scm_state(),
            |mode| {
                let scm = WindowsScm::new()?;
                Self::stop_for_restart(mode, &scm)
            },
            || self.run_action("start"),
            || self.wait_for_service_ready(STATUS_TIMEOUT),
        );
        match result {
            Ok(()) if mode == RestartMode::Automatic => {}
            Ok(()) => println!("Служба перезапущена и готова к работе."),
            Err(RestartError::Skipped) => {
                println!("Служба не работает. Автоматический перезапуск пропущен.")
            }
            Err(RestartError::StopFailed) => println!("Не удалось подтвердить остановку службы."),
            Err(RestartError::StopTimeout) => println!("Истекло время ожидания остановки службы."),
            Err(RestartError::StartFailed) => println!("Не удалось запустить службу."),
            Err(RestartError::NotReady) => {
                println!("Служба не подтвердила готовность в отведённое время.")
            }
        }
        result.is_ok()
    }

    fn config_status(&self, deadline: Instant) -> Option<Value> {
        serde_json::from_str(&status_document(self.path(), deadline)?).ok()
    }

    fn apply_settings(&self, dir: &Path, voice: Option<(&str, &str)>) {
        let result = apply_config_change(
            dir,
            voice,
            |until| self.config_status(until),
            || matches!(scm_state(), Ok(ServiceState::Stopped)),
            |version| apply_config(self.path(), dir, version),
            || self.restart(RestartMode::Automatic),
        );
        Self::report_config(result);
    }

    fn report_config(result: Result<ConfigOutcome, SetupError>) {
        match result {
            Ok(ConfigOutcome::Active) => println!("Настройки применены."),
            Ok(ConfigOutcome::Restarted) => println!("Служба перезапущена. Настройки применены."),
            Ok(ConfigOutcome::Offline) => println!("Настройки сохранены до запуска службы."),
            Ok(ConfigOutcome::Restored) => println!("Исходный service.toml восстановлен."),
            Err(error) => println!("{error}"),
        }
    }

    fn wait_for_service_ready(&self, timeout: Duration) -> bool {
        wait_until_ready(timeout, Instant::now, std::thread::sleep, |deadline| {
            probe_readiness(&self.path, deadline) == Readiness::Ready
        })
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
        let preflight = ensure_service_ready(
            || probe_readiness(&self.path, Instant::now() + STATUS_TIMEOUT),
            || {
                println!("Служба AdaptiveDPI остановлена — запускаю службу перед калибровкой...");
                self.run_action("start")
            },
            || self.wait_for_service_ready(Duration::from_secs(5)),
        );
        match preflight {
            CalibratePreflight::Ready | CalibratePreflight::StartedAndReady => {
                // Older CLIs prompt on stdout. Keep that stream visible unless the
                // executable explicitly supports the machine-readable result.
                if !supports_calibration_result(
                    Command::new(self.path()).arg("--setup-capabilities"),
                ) {
                    self.run_inherited(calibrate_menu_args(), "калибровку");
                    return;
                }
                let before = self
                    .config_status(Instant::now() + STATUS_TIMEOUT)
                    .unwrap_or_default();
                let result = Command::new(self.path())
                    .args(calibrate_menu_args())
                    .env("ADPI_SETUP_CALIBRATION_RESULT", "1")
                    .stdin(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .output();
                let summary = match result {
                    Ok(output) if output.status.success() => {
                        serde_json::from_slice::<Value>(&output.stdout).ok()
                    }
                    _ => {
                        println!("Не удалось завершить калибровку.");
                        return;
                    }
                };
                let Some(summary) = summary else {
                    println!("Не удалось подтвердить результат калибровки.");
                    return;
                };
                if summary["saved"] != true {
                    if let Some(reason) = summary["apply_blocked_reason"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        println!("Применение заблокировано: {reason}");
                    }
                    return;
                }
                let Some(target) = summary["new_version"].as_u64() else {
                    println!("{}", unconfirmed_config());
                    return;
                };
                let Ok(dir) = data_root() else {
                    println!("{}", unconfirmed_config());
                    return;
                };
                // The CLI has exited and released its lease. Require a fresh status
                // without another session before asking SCM to stop the service.
                Self::report_config(confirm_config(
                    &before,
                    target,
                    calibration_restart_allowed(preflight, &before, &summary, target),
                    Instant::now() + STATUS_TIMEOUT,
                    |until| self.config_status(until),
                    || verify_config(&dir, target, None, true),
                    || self.restart(RestartMode::Automatic),
                ));
            }
            CalibratePreflight::StartFailed => {
                println!("Не удалось запустить службу AdaptiveDPI; калибровка отменена.");
            }
            CalibratePreflight::StillUnreachable => {
                println!(
                    "Служба AdaptiveDPI не ответила по IPC после запуска; проверьте состояние пунктом [8] (Диагностика сервисов)."
                );
            }
            CalibratePreflight::Unavailable => {
                println!(
                    "Готовность службы не подтверждена; проверьте SCM и ответ IPC пунктом [8]."
                );
            }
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

/// Copies the updater-installed root CLI binary over the package copy the
/// menu runs, and removes any stale duplicate `service\adpi-service.exe`.
/// Missing root source is skipped; copy or rename failures are returned to the
/// caller instead of being silently ignored.
fn sync_root_binaries(install_root: &Path) -> Result<(), SetupFailure> {
    let service_dir = install_root.join(crate::SERVICE_SUBDIR);
    let source = install_root.join(CLI_EXE);
    match fs::symlink_metadata(&source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось проверить {}: {error}",
                source.display()
            )));
        }
        Ok(_) => {
            crate::install::replace_binary_in_dir(install_root, &service_dir, CLI_EXE)?;
        }
    }
    let stale_service = service_dir.join(SERVICE_EXE);
    let _ = fs::remove_file(&stale_service);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{
        calibrate_menu_args, capture_status, diagnose_suite_menu_args,
        parse_autostart_enabled_from_json, parse_menu_choice, parse_settings_choice,
        pipeline_attached, render_main_menu_items, render_settings_menu_items,
        render_status_with_config, sync_root_binaries, system_powershell,
        toggle_voice_in_service_toml, validate_voice_toml_invariants, MenuChoice, SettingsChoice,
        MAX_STATUS_BYTES,
    };

    #[test]
    fn restart_stops_on_failure() {
        use super::{
            restart_and_verify, RestartError, RestartMode, ServiceControlError, ServiceState,
        };

        let mut starts = 0;
        for (stop_result, expected) in [
            (
                Err(ServiceControlError::AdminRequired),
                RestartError::StopFailed,
            ),
            (
                Err(ServiceControlError::StopTimeout(ServiceState::StopPending)),
                RestartError::StopTimeout,
            ),
            (Ok(ServiceState::StopPending), RestartError::StopFailed),
        ] {
            assert_eq!(
                restart_and_verify(
                    RestartMode::Explicit,
                    Ok(ServiceState::Running),
                    |_| stop_result,
                    || {
                        starts += 1;
                        true
                    },
                    || panic!("unexpected readiness probe"),
                ),
                Err(expected)
            );
        }
        assert_eq!(starts, 0);
    }

    #[test]
    fn automatic_restart_requires_our_stop_to_be_accepted() {
        use super::{
            restart_and_verify, CliSource, RestartError, RestartMode, ServiceControlError,
            ServiceState,
        };
        use adpi_win::service_manager::Scm;
        use std::path::Path;
        use std::sync::Mutex;

        struct ManualStop(Mutex<ServiceState>);
        impl Scm for ManualStop {
            fn is_elevated(&self) -> Result<bool, ServiceControlError> {
                Ok(true)
            }

            fn query(&self) -> Result<ServiceState, ServiceControlError> {
                let mut state = self.0.lock().unwrap();
                let observed = *state;
                if observed == ServiceState::StopPending {
                    *state = ServiceState::Stopped;
                }
                Ok(observed)
            }

            fn stop(&self) -> Result<(), ServiceControlError> {
                // A manual stop wins after the last Running query.
                *self.0.lock().unwrap() = ServiceState::Stopped;
                Err(ServiceControlError::Scm("already stopped".into()))
            }

            fn start(&self) -> Result<(), ServiceControlError> {
                panic!("unexpected SCM start")
            }

            fn create(&self, _: &Path) -> Result<(), ServiceControlError> {
                panic!("unexpected create")
            }

            fn delete(&self) -> Result<(), ServiceControlError> {
                panic!("unexpected delete")
            }
        }

        for state in [
            ServiceState::Stopped,
            ServiceState::StopPending,
            ServiceState::Running,
        ] {
            let scm = ManualStop(Mutex::new(state));
            let mut starts = 0;
            let result = restart_and_verify(
                RestartMode::Automatic,
                Ok(ServiceState::Running),
                |mode| CliSource::stop_for_restart(mode, &scm),
                || {
                    starts += 1;
                    true
                },
                || true,
            );
            assert_eq!(starts, 0, "{state:?}");
            assert_eq!(result, Err(RestartError::StopFailed));
        }
    }

    #[test]
    fn restart_respects_manual_stop() {
        use super::{restart_and_verify, RestartError, RestartMode, ServiceState};

        for mode in [RestartMode::Explicit, RestartMode::Automatic] {
            let mut starts = 0;
            let result = restart_and_verify(
                mode,
                Ok(ServiceState::Stopped),
                |_| panic!("already stopped"),
                || {
                    starts += 1;
                    true
                },
                || true,
            );
            match mode {
                RestartMode::Explicit => {
                    assert_eq!(result, Ok(()));
                    assert_eq!(starts, 1);
                }
                RestartMode::Automatic => {
                    assert_eq!(result, Err(RestartError::Skipped));
                    assert_eq!(starts, 0);
                }
            }
        }
        assert_eq!(
            restart_and_verify(
                RestartMode::Automatic,
                Err("SCM unavailable".to_owned()),
                |_| panic!("unexpected stop"),
                || panic!("unexpected start"),
                || panic!("unexpected readiness probe"),
            ),
            Err(RestartError::StopFailed)
        );
        assert_eq!(
            restart_and_verify(
                RestartMode::Explicit,
                Ok(ServiceState::Stopped),
                |_| panic!("already stopped"),
                || false,
                || panic!("unexpected readiness probe"),
            ),
            Err(RestartError::StartFailed)
        );
    }

    #[test]
    fn restart_waits_for_ready() {
        use super::{
            restart_and_verify, wait_until_ready, RestartError, RestartMode, ServiceState,
        };
        use std::cell::Cell;

        for (delay, expected) in [(600, Ok(())), (1000, Err(RestartError::NotReady))] {
            let clock = Cell::new(Instant::now());
            let stopped = clock.get() + Duration::from_secs(3);
            let ready = stopped + Duration::from_millis(delay);
            let mut starts = 0;
            let result = restart_and_verify(
                RestartMode::Automatic,
                Ok(ServiceState::Running),
                |_| {
                    clock.set(stopped);
                    Ok(ServiceState::Stopped)
                },
                || {
                    assert_eq!(clock.get(), stopped);
                    starts += 1;
                    true
                },
                || {
                    wait_until_ready(
                        Duration::from_secs(1),
                        || clock.get(),
                        |duration| clock.set(clock.get() + duration),
                        |_| clock.get() >= ready,
                    )
                },
            );
            assert_eq!(result, expected);
            assert_eq!(starts, 1);
            assert_eq!(clock.get(), ready);
        }
    }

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

    fn voice_fixture(name: &str) -> PathBuf {
        let dir = scratch(name);
        for file in ["service.toml", "domains.toml", "strategies.toml"] {
            fs::copy(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../config")
                    .join(file),
                dir.join(file),
            )
            .unwrap();
        }
        dir
    }

    fn voice_change_case(
        name: &str,
        apply: impl FnOnce(&std::path::Path, &adpi_config::FileConfigStore) -> Option<serde_json::Value>,
        after: &str,
    ) -> (
        Result<super::ConfigOutcome, crate::payload::SetupError>,
        String,
        String,
        String,
    ) {
        let dir = voice_fixture(name);
        let store = adpi_config::FileConfigStore::open(
            &dir,
            std::sync::Arc::new(adpi_config::SystemClock::new()),
        )
        .unwrap();
        let path = dir.join("service.toml");
        let raw = fs::read_to_string(&path).unwrap();
        let updated = toggle_voice_in_service_toml(&raw, false).unwrap();
        let mut second: serde_json::Value = serde_json::from_str(after).unwrap();
        let mut document = apply_status("active", 1);
        document["config"] = second["config"].take();
        document["config"]["restart_required"] =
            (document["config"]["state"] == "requires_restart").into();
        let mut statuses = [
            apply_status("active", 1),
            document.clone(),
            document,
            apply_status("active", 2),
        ]
        .into_iter();
        let result = super::apply_config_change(
            &dir,
            Some((&raw, &updated)),
            |_| statuses.next(),
            || false,
            |version| {
                assert_eq!(version, Some(1));
                assert_eq!(fs::read_to_string(&path).unwrap(), updated);
                apply(&dir, &store)
            },
            || true,
        );
        let actual = fs::read_to_string(&path).unwrap();
        fs::remove_dir_all(dir).unwrap();
        (result, actual, raw, updated)
    }

    #[test]
    fn voice_pre_commit_rejection_restores_original() {
        for code in [
            "calibration_busy",
            "test_override_busy",
            "invalid_config",
            "config_unreadable",
            "config_locked",
            "config_stale",
            "config_apply_unavailable",
            "config_generation_conflict",
            "access_denied",
            "invalid_request",
            "unknown_command",
            "version_mismatch",
        ] {
            let (result, actual, raw, _) = voice_change_case(
                code,
                |_, _| Some(serde_json::json!({"status":"error","code":code})),
                r#"{"config":{"persisted_version":1,"state":"active","active_version":1}}"#,
            );
            assert!(
                matches!(result, Ok(super::ConfigOutcome::Restored)),
                "{code}: {result:?}"
            );
            assert_eq!(actual, raw, "{code}");
        }
    }

    #[test]
    fn voice_offline_first_save_persists_initial_version() {
        let dir = voice_fixture("offline-first");
        let path = dir.join("service.toml");
        let raw = fs::read_to_string(&path).unwrap();
        let updated = toggle_voice_in_service_toml(&raw, false).unwrap();
        let result = super::apply_config_change(
            &dir,
            Some((&raw, &updated)),
            |_| None,
            || true,
            |version| {
                assert_eq!(version, None);
                assert!(!dir.join(adpi_config::ACTIVE_FILE_NAME).exists());
                assert_eq!(fs::read_to_string(&path).unwrap(), updated);
                let store = super::config_store(&dir).unwrap();
                let report = store
                    .reload_from_sources_checked(|_| Ok(()), |error| error)
                    .unwrap();
                assert_eq!(report.new_version.get(), 1);
                Some(
                    serde_json::json!({"scope":"offline","new_version":report.new_version.get(),"applied":false}),
                )
            },
            || panic!("unexpected restart"),
        );
        assert_eq!(result.unwrap(), super::ConfigOutcome::Offline);
        assert!(dir.join(adpi_config::ACTIVE_FILE_NAME).is_file());
        assert_eq!(fs::read_to_string(&path).unwrap(), updated);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn voice_publish_failure_keeps_advanced_store() {
        use adpi_config::ConfigStore;
        let (result, actual, _, updated) = voice_change_case(
            "publish",
            |_, store| {
                store.reload_from_sources().unwrap();
                Some(serde_json::json!({"status":"error","code":"policy_apply_failed"}))
            },
            r#"{"config":{"persisted_version":2,"state":"failed","active_version":1}}"#,
        );
        assert!(result.is_err());
        assert_eq!(actual, updated);
    }

    #[test]
    fn voice_active_after_lost_reply() {
        use adpi_config::ConfigStore;
        let (result, actual, _, updated) = voice_change_case(
            "lost",
            |_, store| {
                store.reload_from_sources().unwrap();
                None
            },
            &apply_status("active", 2).to_string(),
        );
        assert_eq!(result.unwrap(), super::ConfigOutcome::Active);
        assert_eq!(actual, updated);
    }

    #[test]
    fn voice_active_version_must_match_the_candidate() {
        use adpi_config::ConfigStore;
        let (result, actual, _, updated) = voice_change_case(
            "other-candidate",
            |dir, store| {
                let mut other = adpi_config::ConfigBundle::load(dir).unwrap();
                other.service.limits.max_data_packets = 1;
                store.apply(other).unwrap();
                None
            },
            r#"{"config":{"persisted_version":2,"state":"active","active_version":2}}"#,
        );
        assert!(result.is_err());
        assert_eq!(actual, updated);
    }

    #[test]
    fn third_party_edit_survives_lost_reply() {
        let (result, actual, _, _) = voice_change_case(
            "third",
            |dir, _| {
                fs::write(dir.join("service.toml"), "# third party\r\n").unwrap();
                None
            },
            r#"{"config":{"persisted_version":1,"state":"active","active_version":1}}"#,
        );
        assert_eq!(actual, "# third party\r\n");
        assert!(result.is_err());
    }

    #[test]
    fn voice_rollback_checks_source_and_snapshot_under_lock() {
        for (name, file) in [
            ("edited-source", "service.toml"),
            ("edited-store", "active.toml"),
        ] {
            let (result, actual, _, updated) = voice_change_case(
                name,
                |dir, _| {
                    fs::write(dir.join(file), "# other writer\r\n").unwrap();
                    Some(serde_json::json!({"status":"error","code":"invalid_config"}))
                },
                r#"{"config":{"persisted_version":1,"state":"active","active_version":1}}"#,
            );
            assert!(result.is_err());
            assert_eq!(
                actual,
                if file == "service.toml" {
                    "# other writer\r\n"
                } else {
                    &updated
                }
            );
        }
    }

    #[test]
    fn voice_lost_reply_without_commit_evidence_keeps_candidate() {
        let (result, actual, _, updated) = voice_change_case(
            "uncertain",
            |_, _| None,
            r#"{"config":{"persisted_version":1,"state":"active","active_version":1}}"#,
        );
        assert!(result.is_err());
        assert_eq!(actual, updated);
    }

    #[test]
    fn domains_online_noop_without_initial_snapshot_is_active() {
        let dir = voice_fixture("domains-noop");
        let store = super::config_store(&dir).unwrap();
        let snapshot = dir.join(adpi_config::ACTIVE_FILE_NAME);
        assert!(!snapshot.exists());
        let result = super::apply_config_change(
            &dir,
            None,
            |_| Some(apply_status("active", 1)),
            || false,
            |expected| {
                assert_eq!(expected, Some(1));
                let (report, ()) = store
                    .apply_prepared(
                        || {
                            adpi_config::ConfigBundle::load(&dir)
                                .map(|bundle| (bundle, ()))
                                .map_err(|error| error.to_string())
                        },
                        |error| error.to_string(),
                    )
                    .unwrap();
                assert_eq!(report.old_version, report.new_version);
                assert_eq!(report.new_version.get(), 1);
                assert!(!snapshot.exists());
                Some(serde_json::json!({"state":"active","new_version":1,"persisted_version":1}))
            },
            || panic!("unexpected restart"),
        );
        assert_eq!(result.unwrap(), super::ConfigOutcome::Active);
        assert!(!snapshot.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn domains_missing_snapshot_rejected_after_offline_apply_or_snapshot_deletion() {
        use adpi_config::ConfigStore;
        for offline in [true, false] {
            let dir = voice_fixture(if offline {
                "offline-missing"
            } else {
                "deleted-snapshot"
            });
            let snapshot = dir.join(adpi_config::ACTIVE_FILE_NAME);
            if !offline {
                super::config_store(&dir)
                    .unwrap()
                    .reload_from_sources()
                    .unwrap();
                assert!(snapshot.is_file());
            }
            let result = super::apply_config_change(
                &dir,
                None,
                |_| (!offline).then(|| apply_status("active", 1)),
                || offline,
                |_| {
                    if !offline {
                        fs::remove_file(&snapshot).unwrap();
                    }
                    Some(serde_json::json!({"scope":"offline","new_version":1}))
                },
                || panic!("unexpected restart"),
            );
            assert!(result.is_err());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn domains_apply_once_then_verify_without_touching_user_files() {
        use adpi_config::{ConfigStore, ConfigVersionProvider};
        let dir = voice_fixture("domains-apply");
        let store = super::config_store(&dir).unwrap();
        store.reload_from_sources().unwrap();
        let path = dir.join("domains.toml");
        let edited = fs::read_to_string(&path)
            .unwrap()
            .replacen("discord.com", "example.org", 1);
        fs::write(&path, &edited).unwrap();
        for old in [1, 2] {
            let mut statuses = [
                apply_status("active", old),
                apply_status("requires_restart", 2),
                apply_status("requires_restart", 2),
                apply_status("active", 2),
            ]
            .into_iter();
            let mut restarts = 0;
            let result = super::apply_config_change(
                &dir,
                None,
                |_| statuses.next(),
                || false,
                |expected| {
                    assert_eq!(expected, Some(old));
                    store.reload_from_sources().unwrap();
                    Some(
                        serde_json::json!({"state":"requires_restart","new_version":2,
                        "persisted_version":2,"restart_required":true,"applied":true}),
                    )
                },
                || {
                    restarts += 1;
                    true
                },
            );
            assert_eq!(store.current_version().get(), 2);
            assert_eq!(result.is_ok(), old == 1);
            assert_eq!(restarts, u32::from(old == 1));
            assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn calibration_restart_needs_a_saved_change_and_a_previously_running_service() {
        let before = apply_status("active", 1);
        let mut summary = serde_json::json!({"saved":true,"new_version":2,"restart_required":true,"state":"requires_restart"});
        assert!(super::calibration_restart_allowed(
            super::CalibratePreflight::Ready,
            &before,
            &summary,
            2
        ));
        assert!(!super::calibration_restart_allowed(
            super::CalibratePreflight::StartedAndReady,
            &before,
            &summary,
            2
        ));
        assert!(!super::calibration_restart_allowed(
            super::CalibratePreflight::Ready,
            &before,
            &summary,
            1
        ));
        summary["saved"] = false.into();
        assert!(!super::calibration_restart_allowed(
            super::CalibratePreflight::Ready,
            &before,
            &summary,
            2
        ));
    }

    fn apply_status(state: &str, version: u64) -> serde_json::Value {
        serde_json::json!({
            "state":"running","paused":false,"calibration_active":false,"fatal":false,
            "pipeline":"attached","applied":true,
            "config":{"persisted_version":version,"active_version":version,
                      "state":state,"restart_required":state=="requires_restart"}
        })
    }

    #[test]
    fn config_active_requires_a_ready_service() {
        for field in [
            serde_json::json!({"fatal":true}),
            serde_json::json!({"state":"stopping"}),
        ] {
            let mut status = apply_status("active", 1);
            status
                .as_object_mut()
                .unwrap()
                .extend(field.as_object().unwrap().clone());
            assert!(super::confirm_config(
                &apply_status("active", 1),
                1,
                false,
                Instant::now() + Duration::from_secs(2),
                |_| Some(status.clone()),
                || Ok(()),
                || panic!("unexpected restart"),
            )
            .is_err());
        }
    }

    #[test]
    fn config_restart_needs_current_permission_and_active_target_afterwards() {
        let initial = apply_status("active", 1);
        let required = apply_status("requires_restart", 2);
        let active = apply_status("active", 2);
        for (field, value) in [
            ("paused", serde_json::json!(true)),
            ("state", serde_json::json!("paused")),
            ("state", serde_json::json!("stopped")),
            ("calibration_active", serde_json::json!(true)),
            ("calibration_active", serde_json::Value::Null),
            ("fatal", serde_json::json!(true)),
        ] {
            let mut last = required.clone();
            last[field] = value;
            let mut statuses = [required.clone(), last].into_iter();
            let result = super::confirm_config(
                &initial,
                2,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                |_| statuses.next(),
                || Ok(()),
                || panic!("forbidden restart: {field}"),
            );
            assert!(result.is_err());
        }
        for (last, ok) in [
            (active.clone(), true),
            (apply_status("active", 3), false),
            (required.clone(), false),
        ] {
            let mut statuses = [required.clone(), required.clone(), last].into_iter();
            let mut count = 0;
            let result = super::confirm_config(
                &initial,
                2,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                |_| statuses.next(),
                || Ok(()),
                || {
                    count += 1;
                    true
                },
            );
            assert_eq!(count, 1);
            assert_eq!(result.is_ok(), ok);
        }
    }

    #[test]
    fn config_waits_for_pending_but_never_restarts_on_timeout_or_version_drift() {
        let initial = apply_status("active", 1);
        let pending = apply_status("pending", 2);
        for (next, ok) in [
            (apply_status("active", 2), true),
            (apply_status("requires_restart", 3), false),
            (apply_status("failed", 2), false),
        ] {
            let mut statuses = [pending.clone(), next].into_iter();
            let result = super::confirm_config(
                &initial,
                2,
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                |_| statuses.next(),
                || Ok(()),
                || panic!("unexpected restart"),
            );
            assert_eq!(result.is_ok(), ok);
        }
        let result = super::confirm_config(
            &initial,
            2,
            true,
            std::time::Instant::now(),
            |_| panic!("expired"),
            || Ok(()),
            || panic!("unexpected restart"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn voice_restart_requires_successful_reply_and_matching_store() {
        use adpi_config::ConfigStore;
        for (name, reply, expected_restart) in [
            (
                "restart",
                Some(
                    serde_json::json!({"new_version":2,"persisted_version":2,"state":"requires_restart","restart_required":true}),
                ),
                true,
            ),
            ("no-restart", None, false),
        ] {
            let (result, actual, _, updated) = voice_change_case(
                name,
                |_, store| {
                    store.reload_from_sources().unwrap();
                    reply
                },
                r#"{"config":{"persisted_version":2,"state":"requires_restart","active_version":1}}"#,
            );
            assert_eq!(
                matches!(result, Ok(super::ConfigOutcome::Restarted)),
                expected_restart
            );
            assert_eq!(actual, updated);
        }
    }

    #[test]
    fn voice_rejects_stale_initial_bytes() {
        let dir = voice_fixture("stale-voice");
        let path = dir.join("service.toml");
        let raw = fs::read_to_string(&path).unwrap();
        let result = super::apply_config_change(
            &dir,
            Some(("outdated", "")),
            |_| Some(apply_status("active", 1)),
            || false,
            |_| panic!("unexpected apply"),
            || panic!("unexpected restart"),
        );
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        fs::remove_dir_all(dir).unwrap();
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
    fn sync_root_binaries_replaces_cli_and_removes_stale_service_copy() {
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
        assert!(
            !service.join(crate::SERVICE_EXE).exists(),
            "stale service\\adpi-service.exe duplicate must be removed"
        );
        assert!(
            !service
                .read_dir()
                .expect("read service dir")
                .flatten()
                .any(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.contains(".new-") || name.contains(".old-")
                }),
            "no leftover .new-* or .old-* files"
        );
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
        // Make `service` a regular file so staging into `service\<cli>.new-*` fails deterministically.
        fs::create_dir_all(&root).expect("root dir");
        fs::write(&service, b"not a directory").expect("blocking file");
        fs::write(root.join(crate::CLI_EXE), b"new cli").expect("root cli");
        let err = sync_root_binaries(&root).expect_err("replacement failure must be returned");
        assert!(!err.to_string().is_empty());
        assert!(service.is_file());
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
    fn setup_reports_dns_fallback_observation_state() {
        let current = r#"{"dns_fallback":"no-observation-source"}"#;
        let current = render_status_with_config(current, None).expect("renders");
        assert!(current.contains("Резервный DNS: источник наблюдений отсутствует"));
        let legacy = render_status_with_config("{}", None).expect("renders");
        assert!(legacy.contains("Резервный DNS: статус неизвестен"));
    }

    #[test]
    fn setup_displays_managed_version_and_requires_recovery_on_conflict() {
        use adpi_win::installer::{
            InstallOptions, InstallRecord, INSTALL_RECORD_SCHEMA_VERSION, PRODUCT_NAME,
        };

        let directory = scratch("display-version");
        let options = InstallOptions {
            source_dir: directory.join("source"),
            program_files_dir: directory.join("program-files"),
            program_data_dir: directory.join("program-data"),
        };
        let root = options.install_root();
        let data = options.data_root();
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&data).unwrap();
        assert_eq!(
            super::display_version_at(&root, &data),
            "(версия установки неизвестна)"
        );
        let record = InstallRecord {
            schema_version: INSTALL_RECORD_SCHEMA_VERSION,
            product_version: "1.0.1".to_owned(),
            service_name: PRODUCT_NAME.to_owned(),
            install_id: "setup-version-test".to_owned(),
            install_root: root.clone(),
            data_root: data.clone(),
        };
        fs::write(
            data.join("install.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert_eq!(super::display_version_at(&root, &data), "v1.0.1");
        fs::write(
            root.join("install.json"),
            br#"{"version":"1.0.2","channel":"stable"}"#,
        )
        .unwrap();
        assert_eq!(
            super::display_version_at(&root, &data),
            "(требуется восстановление записи установки)"
        );
        fs::remove_dir_all(directory).unwrap();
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
            "[S] Настройки",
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
        assert_eq!(parse_menu_choice("s"), Some(MenuChoice::Settings));
        assert_eq!(parse_menu_choice("S"), Some(MenuChoice::Settings));
        assert_eq!(parse_menu_choice(" s \r\n"), Some(MenuChoice::Settings));
        assert_eq!(parse_menu_choice("0"), Some(MenuChoice::Exit));

        assert_eq!(parse_menu_choice(""), None);
        assert_eq!(parse_menu_choice("10"), None);
        assert_eq!(parse_menu_choice("-1"), None);
        assert_eq!(parse_menu_choice("diagnose"), None);
    }

    #[test]
    fn settings_menu_renders_and_parses_choices() {
        let menu = render_settings_menu_items(Some(true), Some(false));
        let lines: Vec<&str> = menu.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("[1] Автозапуск с Windows"));
        assert!(lines[0].contains("Delayed Auto-Start"));
        assert!(lines[1].contains("[2] Голосовой/игровой UDP-контур"));
        assert!(lines[1].contains("выключен"));
        assert_eq!(lines[2], "[3] Применить пользовательские домены");
        assert_eq!(lines[3], "[0] Назад");

        assert_eq!(
            parse_settings_choice("1"),
            Some(SettingsChoice::ToggleAutostart)
        );
        assert_eq!(
            parse_settings_choice(" 2\r\n"),
            Some(SettingsChoice::ToggleVoice)
        );
        assert_eq!(
            parse_settings_choice("3"),
            Some(SettingsChoice::ApplyDomains)
        );
        assert_eq!(parse_settings_choice("0"), Some(SettingsChoice::Back));
        assert_eq!(parse_settings_choice("s"), None);
        assert_eq!(parse_settings_choice(""), None);
    }

    #[test]
    fn parse_autostart_enabled_reads_json_flag() {
        assert_eq!(
            parse_autostart_enabled_from_json(r#"{"start_mode":"delayed-auto","enabled":true}"#),
            Some(true)
        );
        assert_eq!(
            parse_autostart_enabled_from_json(r#"{"start_mode":"demand","enabled":false}"#),
            Some(false)
        );
        assert_eq!(parse_autostart_enabled_from_json("not json"), None);
    }

    #[test]
    fn toggle_voice_in_service_toml_respects_four_way_invariant() {
        let base_quic_off = r#"
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = false

[voice]
enabled = true

[voice.fake]
ttl = 0
repeats = 6
"#;
        let disabled = toggle_voice_in_service_toml(base_quic_off, false).expect("disable voice");
        let parsed: toml::Value = toml::from_str(&disabled).expect("valid toml");
        validate_voice_toml_invariants(&parsed).expect("invariant holds");
        assert_eq!(parsed["filter"]["udp"].as_bool(), Some(false));
        assert_eq!(parsed["voice"]["enabled"].as_bool(), Some(false));
        assert!(parsed["voice"].get("fake").is_none());

        let reenabled = toggle_voice_in_service_toml(&disabled, true).expect("enable voice");
        let parsed: toml::Value = toml::from_str(&reenabled).expect("valid toml");
        validate_voice_toml_invariants(&parsed).expect("invariant holds");
        assert_eq!(parsed["filter"]["udp"].as_bool(), Some(true));
        assert_eq!(parsed["voice"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["voice"]["fake"]["ttl"].as_integer(), Some(0));
        assert_eq!(parsed["voice"]["fake"]["repeats"].as_integer(), Some(6));

        let base_quic_on = r#"
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = true

[quic]
enabled = true

[voice]
enabled = true

[voice.fake]
ttl = 0
repeats = 6
"#;
        let disabled_with_quic =
            toggle_voice_in_service_toml(base_quic_on, false).expect("disable voice with quic");
        let parsed: toml::Value = toml::from_str(&disabled_with_quic).expect("valid toml");
        validate_voice_toml_invariants(&parsed).expect("invariant holds");
        assert_eq!(
            parsed["filter"]["udp"].as_bool(),
            Some(true),
            "filter.udp must stay true when filter.quic is true"
        );
        assert_eq!(parsed["voice"]["enabled"].as_bool(), Some(false));
        assert!(parsed["voice"].get("fake").is_none());

        let ipv6_on = r#"
version = 1

[filter]
ipv4 = true
ipv6 = true
tcp = true
udp = false
quic = false
"#;
        assert!(
            toggle_voice_in_service_toml(ipv6_on, true).is_err(),
            "voice must fail closed when ipv6 = true"
        );
    }

    #[test]
    fn validate_voice_toml_invariants_matches_adpi_config_bounds() {
        let with_fake = |ttl: i64, repeats: i64| -> toml::Value {
            toml::from_str(&format!(
                r#"
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = false

[voice]
enabled = true

[voice.fake]
ttl = {ttl}
repeats = {repeats}
"#
            ))
            .expect("valid toml")
        };

        assert!(validate_voice_toml_invariants(&with_fake(17, 6)).is_ok());
        assert!(validate_voice_toml_invariants(&with_fake(255, 6)).is_ok());
        assert!(validate_voice_toml_invariants(&with_fake(256, 6)).is_err());
        assert!(validate_voice_toml_invariants(&with_fake(0, 8)).is_ok());
        assert!(validate_voice_toml_invariants(&with_fake(0, 9)).is_err());
    }

    #[test]
    fn diagnose_suite_menu_args_uses_diagnose_suite() {
        assert_eq!(diagnose_suite_menu_args(), &["diagnose", "--suite"]);
    }

    #[test]
    fn calibrate_menu_args_uses_single_pass_ask_apply() {
        assert_eq!(calibrate_menu_args(), &["calibrate", "--ask-apply"]);
    }

    #[test]
    fn calibration_capture_requires_explicit_cli_support() {
        for (script, supported) in [
            ("Write-Output 'calibration-result-v1'", true),
            (
                "Write-Output 'unknown option --setup-capabilities'; exit 2",
                false,
            ),
            ("Write-Output 'calibration-result-v1-extra'", false),
            ("Write-Output 'calibration-result-v1'; exit 1", false),
        ] {
            assert_eq!(
                super::supports_calibration_result(&mut status_stub(script)),
                supported
            );
        }
    }

    #[test]
    fn calibrate_preflight_auto_starts_stopped_service_and_handles_failures() {
        use super::{ensure_service_ready, CalibratePreflight, Readiness};

        // Already running: does not call start or wait.
        let mut started = false;
        let mut waited = false;
        assert_eq!(
            ensure_service_ready(
                || Readiness::Ready,
                || {
                    started = true;
                    true
                },
                || {
                    waited = true;
                    true
                }
            ),
            CalibratePreflight::Ready
        );
        assert!(!started && !waited);

        // Stopped -> start succeeds -> IPC becomes ready.
        assert_eq!(
            ensure_service_ready(|| Readiness::Stopped, || true, || true),
            CalibratePreflight::StartedAndReady
        );

        // Stopped -> start fails -> does not wait.
        let mut waited_on_fail = false;
        assert_eq!(
            ensure_service_ready(
                || Readiness::Stopped,
                || false,
                || {
                    waited_on_fail = true;
                    true
                }
            ),
            CalibratePreflight::StartFailed
        );
        assert!(!waited_on_fail);

        // Stopped -> start succeeds -> IPC never answers.
        assert_eq!(
            ensure_service_ready(|| Readiness::Stopped, || true, || false),
            CalibratePreflight::StillUnreachable
        );
        assert_eq!(
            ensure_service_ready(
                || Readiness::Unavailable,
                || panic!("unknown IPC must not start the service"),
                || false,
            ),
            CalibratePreflight::Unavailable
        );
    }

    #[test]
    fn readiness_requires_valid_status_and_running_scm() {
        use super::{classify_readiness, Readiness, ServiceState};
        let valid = r#"{"state":"running","pipeline":"attached","fatal":false}"#;
        assert_eq!(
            classify_readiness(ServiceState::Running, valid),
            Readiness::Ready
        );
        assert_eq!(
            classify_readiness(ServiceState::Stopped, valid),
            Readiness::Stopped
        );
        assert_eq!(
            classify_readiness(ServiceState::StartPending, valid),
            Readiness::Starting
        );
        for invalid in [
            "not JSON",
            "{}",
            r#"{"state":"running","pipeline":"attached"}"#,
            r#"{"state":"running","pipeline":"attached","fatal":true}"#,
            r#"{"state":"running","pipeline":"detached","fatal":false}"#,
        ] {
            assert_eq!(
                classify_readiness(ServiceState::Running, invalid),
                Readiness::Unavailable
            );
        }
    }
}
