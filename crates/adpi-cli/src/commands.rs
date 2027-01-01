//! CLI parser, IPC mapping and safe lifecycle plans.

mod calibrate;
pub mod clash;
mod diagnose;
pub mod service;
pub mod update;

use std::fmt;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use adpi_config::{
    canonical_domain_pattern, validate_bundle, ConfigBundle, ConfigError, ConfigWarning,
};
use adpi_ipc::{
    decode_frame, encode_frame, Command, ConfigCommand, DomainCommand, ErrorPayload, IpcTransport,
    ProtocolError, RecvFrame, Request, Response, MAX_LOG_TAIL_LINES, PROTOCOL_VERSION,
};
use adpi_model::DomainName;
use adpi_win::doctor::SystemProbes;
use adpi_win::doh;
use serde_json::{json, Value};

const REQUEST_ID: u64 = 1;

/// Бюджет ожидания ответа сервиса.
///
/// Худший штатный ответ сервиса —
/// `adpi_win::ipc_server::MAX_SERVER_RESPONSE_TIME`: control-loop ждёт до 5 s,
/// затем ответ пишется ещё до 5 s. CLI ждёт 15 s, то есть строго больше
/// худшего случая с запасом 5 s: таймаут означает, что сервис сам сдался,
/// а не что CLI поспешил. Запас проверяет контрактный тест.
pub const IPC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

pub mod doctor;
pub mod voice;

/// Код выхода CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    /// Команда выполнена.
    Ok = 0,
    /// Ошибка сервиса/транспорта во время выполнения.
    Runtime = 1,
    /// Некорректные аргументы или локальная конфигурация.
    Usage = 2,
}

impl ExitCode {
    /// Возвращает числовой код выхода.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// Ошибка CLI.
#[derive(Debug)]
pub enum CliError {
    /// Некорректные аргументы.
    Usage(String),
    /// Ошибка локальной конфигурации.
    Config(ConfigError),
    /// Ошибка IPC-протокола/транспорта.
    Transport(ProtocolError),
    /// Ошибка сериализации.
    Json(serde_json::Error),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "usage error: {message}"),
            Self::Config(error) => write!(f, "configuration error: {error}"),
            Self::Transport(error) => write!(f, "IPC error: {error}"),
            Self::Json(error) => write!(f, "JSON error: {error}"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Usage(_) => None,
        }
    }
}

/// Итог CLI-команды с разделёнными потоками вывода.
///
/// Результат команды всегда уходит в stdout, включая отчёт doctor с любым
/// вердиктом, а ошибки, предупреждения конфигурации и подсказки — в stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    /// Код выхода.
    pub code: ExitCode,
    /// Результат команды.
    pub stdout: String,
    /// Ошибки и предупреждения.
    pub stderr: String,
}

impl RunResult {
    /// Успешный результат с указанным кодом выхода.
    #[must_use]
    pub fn ok(code: ExitCode, stdout: impl Into<String>) -> Self {
        Self {
            code,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Ошибка: stdout пуст, текст уходит в stderr.
    #[must_use]
    pub fn failed(code: ExitCode, error: impl Into<String>) -> Self {
        Self {
            code,
            stdout: String::new(),
            stderr: error.into(),
        }
    }

    /// Слитый вывод для контракта run_with_output.
    #[must_use]
    pub fn into_output(self) -> (ExitCode, String) {
        let mut text = self.stdout;
        if !text.is_empty() && !self.stderr.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&self.stderr);
        (self.code, text)
    }
}

/// Ошибка выполнения с машинно-читаемым кодом.
#[derive(Debug)]
struct CliFailure {
    code: ExitCode,
    payload: ErrorPayload,
}

impl CliFailure {
    fn new(code: ExitCode, payload_code: &str, message: impl Into<String>) -> Self {
        Self {
            code,
            payload: ErrorPayload {
                code: payload_code.to_owned(),
                message: message.into(),
            },
        }
    }

    fn render(&self, json: bool) -> String {
        error_output(json, &self.payload.code, &self.payload.message)
    }

    /// Как [`Self::render`], но сохраняет предупреждения конфигурации.
    fn render_with_warnings(&self, json: bool, warnings: &[ConfigWarning]) -> String {
        if !json {
            return format!("{}{}", config_warning_text(warnings), self.payload.message);
        }
        let mut document = json!({
            "status": "error",
            "code": self.payload.code,
            "message": self.payload.message,
        });
        if !warnings.is_empty() {
            document["warnings"] = json!(warnings);
        }
        document.to_string()
    }
}

/// Добавляет предупреждения к JSON-результату apply.
///
/// Если сервис вернул объект, предупреждения становятся полем
/// `warnings`; иначе ответ оборачивается, чтобы не потерять ни одно из двух.
fn attach_config_warnings(value: Value, warnings: &[ConfigWarning]) -> Value {
    if warnings.is_empty() {
        return value;
    }
    match value {
        Value::Object(mut map) => {
            map.insert("warnings".to_owned(), json!(warnings));
            Value::Object(map)
        }
        other => json!({"result": other, "warnings": warnings}),
    }
}

/// Команда CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    /// Показать справку.
    Help,
    /// Статус сервиса.
    Status,
    /// Диагностика.
    Doctor,
    /// Компактный отредактированный отчёт doctor для GitHub Issue.
    DoctorIssue,
    /// Локально проверить конфигурацию.
    ConfigValidate(String),
    /// Сравнить системный DNS и DoH для домена.
    DnsCheck(String),
    /// Read-only диагностика DPI (DNS, TCP/443, TLS/SNI) для домена.
    Diagnose(String),
    /// Read-only пакетная диагностика DPI для контрольного сайта и ключевых сервисов.
    DiagnoseSuite,
    /// Активная автокалибровка стратегий обхода DPI.
    Calibrate {
        /// Имя сервиса (`youtube`, `discord`, `roblox`, `x`, `all`), если задан `--service`.
        service: Option<String>,
        /// Конкретный точный домен, если задан `--domain`.
        domain: Option<String>,
        /// Режим применения найденной стратегии к `domains.toml`.
        apply_mode: CalibrateApplyMode,
        /// Разрешить `--apply` для подтверждённых сервисов при частичном проходе (`partial`).
        allow_partial: bool,
        /// Расширенный проход: проверять все доступные Phase-2 стратегии, включённые в службе.
        extended: bool,
    },
    /// Применить конфигурацию через сервис.
    ConfigApply(String),
    /// Применить конфигурацию при совпадении ожидаемого поколения.
    ConfigApplyChecked {
        /// Каталог конфигурации.
        path: String,
        /// Ожидаемая сохранённая версия.
        expected_version: u64,
    },
    /// Проверить кандидат и показать последствия применения через сервис.
    ConfigPreview(String),
    /// Показать домены.
    DomainsList,
    /// Показать полное состояние выбора с трафиком постранично.
    DomainsListSelection {
        /// Смещение первой строки.
        offset: u32,
        /// Число строк на страницу.
        limit: u32,
    },
    /// Добавить домен.
    DomainsAdd(String),
    /// Удалить домен.
    DomainsRemove(String),
    /// Maintenance direct mode.
    Pause,
    /// Выйти из maintenance direct mode.
    Resume,
    /// Явно включить или выключить автоматические смены стратегий.
    AutoSwitch {
        /// True включает автоматическую адаптацию.
        enabled: bool,
    },
    /// Проверить стратегию домена.
    Probe(String),
    /// Последние строки лога.
    LogTail(u32),
    /// Terminal shutdown.
    Shutdown,
    /// Read or change delayed autostart in Windows SCM.
    Autostart(Option<bool>),
    /// Enable or disable the `[voice]` UDP contour in `service.toml`.
    Voice {
        /// True enables `[voice]`; false disables it.
        enable: bool,
    },
    /// Установить службу из portable package.
    Install,
    /// Запустить установленную службу.
    Start,
    /// Остановить установленную службу.
    Stop,
    /// Удалить записанную установку службы.
    Uninstall,
    /// Проверить и установить обновление из GitHub Releases.
    Update {
        /// Только проверить релиз, ничего не устанавливать.
        check: bool,
    },
    /// Download and verify the full-app installer (`AdaptiveDPI-Setup.exe`).
    UpdateSetup,
    /// Recover a local update interrupted before file changes.
    UpdateRecover,
    /// Internal handoff: apply an already-staged release attempt.
    UpdateApplyStaged(std::path::PathBuf),
    /// Manage AdaptiveDPI DIRECT rules inside a Clash Verge `.yaml` profile.
    Clash(clash::ClashAction),
    /// Patch a Clash Verge `.yaml` profile with local AdaptiveDPI `DIRECT` rules.
    ClashPatch {
        /// Path to the input Clash Verge `.yaml` file.
        input: String,
        /// Path to the output `.yaml` file (`-o` / `--output`).
        output: String,
        /// Optional explicit path to `domains.toml` (`--domains`).
        domains: Option<String>,
    },
}

/// Режим применения результатов автокалибровки (`adpi calibrate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrateApplyMode {
    /// Только диагностика и рекомендация без изменения `domains.toml`.
    DryRun,
    /// Обновить `domains.toml` и применить конфигурацию по IPC.
    Apply,
    /// Показать отчёт и запросить подтверждение перед обновлением `domains.toml`.
    Ask,
}

/// Разобранная команда CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cli {
    /// Команда.
    pub command: CliCommand,
    /// Нужен JSON output.
    pub json: bool,
    /// Doctor выполняется локально, без IPC.
    pub local: bool,
}

/// Разбирает аргументы без внешних CLI-зависимостей.
pub fn parse<I, S>(args: I) -> Result<Cli, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_owned())
        .skip(1)
        .collect();
    let mut json = false;
    let mut local = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "--json" => {
                if json {
                    return Err(CliError::Usage("duplicate --json flag".to_owned()));
                }
                json = true;
            }
            "--local" => {
                if local {
                    return Err(CliError::Usage("duplicate --local flag".to_owned()));
                }
                local = true;
            }
            _ => filtered.push(arg),
        }
    }
    let args = filtered;
    let Some((name, rest)) = args.split_first() else {
        return Err(CliError::Usage("missing command".to_owned()));
    };
    let command = match name.as_str() {
        "--help" | "-h" | "help" if rest.is_empty() => CliCommand::Help,
        "status" if rest.is_empty() => CliCommand::Status,
        "doctor" if rest.is_empty() => CliCommand::Doctor,
        "doctor" if rest.len() == 1 && rest[0] == "--issue" => CliCommand::DoctorIssue,
        "config" if rest.first().map(String::as_str) == Some("validate") && rest.len() == 2 => {
            CliCommand::ConfigValidate(rest[1].clone())
        }
        "config" if rest.first().map(String::as_str) == Some("apply") && rest.len() == 2 => {
            CliCommand::ConfigApply(rest[1].clone())
        }
        "config" if rest.first().map(String::as_str) == Some("preview") && rest.len() == 2 => {
            CliCommand::ConfigPreview(rest[1].clone())
        }
        "config" if rest.len() == 4 && rest[0] == "apply" && rest[2] == "--expected-version" => {
            let expected_version = rest[3]
                .parse::<u64>()
                .map_err(|_| CliError::Usage("invalid --expected-version".to_owned()))?;
            CliCommand::ConfigApplyChecked {
                path: rest[1].clone(),
                expected_version,
            }
        }
        "dns" if rest.first().map(String::as_str) == Some("check") && rest.len() == 2 => {
            if rest[1].parse::<std::net::IpAddr>().is_ok() {
                return Err(CliError::Usage(
                    "dns check expects a DNS name, not an IP literal".to_owned(),
                ));
            }
            CliCommand::DnsCheck(validate_exact_domain(&rest[1])?)
        }
        "diagnose" if rest.len() == 1 => {
            if rest[0] == "--suite" {
                CliCommand::DiagnoseSuite
            } else {
                if rest[0].parse::<std::net::IpAddr>().is_ok() {
                    return Err(CliError::Usage(
                        "diagnose expects a DNS name, not an IP literal".to_owned(),
                    ));
                }
                CliCommand::Diagnose(validate_exact_domain(&rest[0])?)
            }
        }
        "diagnose" if rest.len() >= 2 && rest.iter().any(|arg| arg == "--suite") => {
            return Err(CliError::Usage(
                "diagnose --suite does not accept a domain or extra arguments".to_owned(),
            ));
        }
        "calibrate" => parse_calibrate(rest)?,
        "domains" if rest.first().map(String::as_str) == Some("list") => {
            let flags = &rest[1..];
            if flags.is_empty() {
                CliCommand::DomainsList
            } else {
                let mut selection = false;
                let mut offset = 0_u32;
                let mut limit = adpi_ipc::proto::MAX_SELECTION_PAGE;
                let mut index = 0;
                while index < flags.len() {
                    match flags[index].as_str() {
                        "--selection" => {
                            selection = true;
                            index += 1;
                        }
                        "--offset" if index + 1 < flags.len() => {
                            offset = flags[index + 1].parse::<u32>().map_err(|_| {
                                CliError::Usage("invalid selection offset".to_owned())
                            })?;
                            index += 2;
                        }
                        "--limit" if index + 1 < flags.len() => {
                            limit = flags[index + 1].parse::<u32>().map_err(|_| {
                                CliError::Usage("invalid selection limit".to_owned())
                            })?;
                            index += 2;
                        }
                        other => {
                            return Err(CliError::Usage(format!(
                                "unexpected domains list argument: {other}"
                            )));
                        }
                    }
                }
                if !selection {
                    return Err(CliError::Usage(
                        "--offset/--limit require --selection".to_owned(),
                    ));
                }
                if limit == 0 || limit > adpi_ipc::proto::MAX_SELECTION_PAGE {
                    return Err(CliError::Usage(format!(
                        "selection limit must be 1..={}",
                        adpi_ipc::proto::MAX_SELECTION_PAGE
                    )));
                }
                CliCommand::DomainsListSelection { offset, limit }
            }
        }
        "domains" if rest.first().map(String::as_str) == Some("add") && rest.len() == 2 => {
            CliCommand::DomainsAdd(validate_domain(&rest[1])?)
        }
        "domains" if rest.first().map(String::as_str) == Some("remove") && rest.len() == 2 => {
            CliCommand::DomainsRemove(validate_domain(&rest[1])?)
        }
        "pause" if rest.is_empty() => CliCommand::Pause,
        "resume" if rest.is_empty() => CliCommand::Resume,
        "auto-switch" if rest.len() == 1 && rest[0] == "enable" => {
            CliCommand::AutoSwitch { enabled: true }
        }
        "auto-switch" if rest.len() == 1 && rest[0] == "disable" => {
            CliCommand::AutoSwitch { enabled: false }
        }
        "probe" if rest.len() == 1 => CliCommand::Probe(validate_exact_domain(&rest[0])?),
        "log-tail" if rest.len() <= 1 => {
            let lines = match rest.first() {
                Some(value) => value
                    .parse::<u32>()
                    .map_err(|_| CliError::Usage("invalid log-tail line count".to_owned()))?,
                None => 100,
            };
            if lines == 0 || lines > MAX_LOG_TAIL_LINES {
                return Err(CliError::Usage(format!(
                    "log-tail lines must be 1..={MAX_LOG_TAIL_LINES}"
                )));
            }
            CliCommand::LogTail(lines)
        }
        "shutdown" if rest.is_empty() => CliCommand::Shutdown,
        "autostart" if rest.len() == 1 => CliCommand::Autostart(match rest[0].as_str() {
            "status" => None,
            "enable" => Some(true),
            "disable" => Some(false),
            _ => {
                return Err(CliError::Usage(
                    "expected autostart status|enable|disable".to_owned(),
                ))
            }
        }),
        "voice" if rest.len() == 1 => CliCommand::Voice {
            enable: match rest[0].as_str() {
                "enable" => true,
                "disable" => false,
                _ => return Err(CliError::Usage("expected voice enable|disable".to_owned())),
            },
        },
        "install" if rest.is_empty() => CliCommand::Install,
        "start" if rest.is_empty() => CliCommand::Start,
        "stop" if rest.is_empty() => CliCommand::Stop,
        "uninstall" if rest.is_empty() => CliCommand::Uninstall,
        "update" if rest.is_empty() => CliCommand::Update { check: false },
        "update" if rest.len() == 1 && rest[0] == "--check" => CliCommand::Update { check: true },
        "update" if rest.len() == 1 && rest[0] == "--setup" => CliCommand::UpdateSetup,
        "update" if rest.len() == 1 && rest[0] == "--recover" => CliCommand::UpdateRecover,
        "update" if rest.len() == 2 && rest[0] == "--apply-staged" => {
            CliCommand::UpdateApplyStaged(std::path::PathBuf::from(&rest[1]))
        }
        "clash" => parse_clash(rest)?,
        _ => {
            return Err(CliError::Usage(format!(
                "unknown or malformed command: {name}"
            )))
        }
    };
    if local && !matches!(command, CliCommand::Doctor | CliCommand::DoctorIssue) {
        return Err(CliError::Usage(
            "--local is only valid for the doctor command".to_owned(),
        ));
    }
    if json && matches!(command, CliCommand::DoctorIssue) {
        return Err(CliError::Usage(
            "--issue cannot be combined with --json".to_owned(),
        ));
    }
    if json
        && matches!(
            command,
            CliCommand::Calibrate {
                apply_mode: CalibrateApplyMode::Ask,
                ..
            }
        )
    {
        return Err(CliError::Usage(
            "--ask-apply cannot be combined with --json".to_owned(),
        ));
    }
    Ok(Cli {
        command,
        json,
        local,
    })
}

fn parse_clash(rest: &[String]) -> Result<CliCommand, CliError> {
    let Some((sub, args)) = rest.split_first() else {
        return Err(CliError::Usage(
            "expected: clash status|patch|restore or clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]"
                .to_owned(),
        ));
    };
    if sub == "status" || sub == "restore" {
        return clash::parse_args(rest)
            .map(CliCommand::Clash)
            .map_err(CliError::Usage);
    }
    if sub != "patch" {
        return Err(CliError::Usage(format!(
            "unknown clash subcommand: {sub} (expected: status, patch, or restore)"
        )));
    }
    let has_profile_flag = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--profile" | "--config-dir" | "--services"));
    let use_file_patch = args.iter().any(|arg| {
        matches!(arg.as_str(), "-o" | "--output" | "--domains")
            || (!arg.starts_with('-') && !has_profile_flag)
    });
    if !use_file_patch {
        return clash::parse_args(rest)
            .map(CliCommand::Clash)
            .map_err(CliError::Usage);
    }
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut domains: Option<String> = None;
    let mut index = 0_usize;
    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::Usage("missing value for -o/--output".to_owned()))?;
                if output.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate -o/--output flag".to_owned()));
                }
                index += 2;
            }
            "--domains" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --domains".to_owned()))?;
                if domains.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --domains flag".to_owned()));
                }
                index += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unexpected clash patch flag: {flag}"
                )));
            }
            positional => {
                if input.replace(positional.to_owned()).is_some() {
                    return Err(CliError::Usage(
                        "clash patch accepts a single <input.yaml> path".to_owned(),
                    ));
                }
                index += 1;
            }
        }
    }
    let input = input.ok_or_else(|| {
        CliError::Usage(
            "missing <input.yaml> (usage: clash patch <input.yaml> -o <output.yaml>)".to_owned(),
        )
    })?;
    let output = output.ok_or_else(|| {
        CliError::Usage(
            "missing -o <output.yaml> (usage: clash patch <input.yaml> -o <output.yaml>)"
                .to_owned(),
        )
    })?;
    Ok(CliCommand::ClashPatch {
        input,
        output,
        domains,
    })
}

fn parse_calibrate(rest: &[String]) -> Result<CliCommand, CliError> {
    let mut service: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut apply_mode: Option<CalibrateApplyMode> = None;
    let mut allow_partial = false;
    let mut extended = false;
    let mut index = 0_usize;

    while index < rest.len() {
        match rest[index].as_str() {
            "--service" => {
                if service.is_some() {
                    return Err(CliError::Usage("duplicate --service flag".to_owned()));
                }
                if index + 1 >= rest.len() || rest[index + 1].starts_with("--") {
                    return Err(CliError::Usage(
                        "--service requires a value (youtube|discord|roblox|x|all)".to_owned(),
                    ));
                }
                let parsed =
                    calibrate::CalibrateService::parse_arg(&rest[index + 1]).ok_or_else(|| {
                        CliError::Usage(format!(
                            "invalid --service value: {} (expected youtube|discord|roblox|x|all)",
                            rest[index + 1]
                        ))
                    })?;
                service = Some(parsed.as_str().to_owned());
                index += 2;
            }
            "--domain" => {
                if domain.is_some() {
                    return Err(CliError::Usage("duplicate --domain flag".to_owned()));
                }
                if index + 1 >= rest.len() || rest[index + 1].starts_with("--") {
                    return Err(CliError::Usage("--domain requires a host name".to_owned()));
                }
                if rest[index + 1].parse::<std::net::IpAddr>().is_ok() {
                    return Err(CliError::Usage(
                        "calibrate --domain expects a DNS name, not an IP literal".to_owned(),
                    ));
                }
                domain = Some(validate_exact_domain(&rest[index + 1])?);
                index += 2;
            }
            "--apply" => match apply_mode {
                Some(CalibrateApplyMode::Apply) => {
                    return Err(CliError::Usage("duplicate --apply flag".to_owned()));
                }
                Some(CalibrateApplyMode::Ask) => {
                    return Err(CliError::Usage(
                        "--apply and --ask-apply cannot be combined".to_owned(),
                    ));
                }
                Some(CalibrateApplyMode::DryRun) | None => {
                    apply_mode = Some(CalibrateApplyMode::Apply);
                    index += 1;
                }
            },
            "--ask-apply" => match apply_mode {
                Some(CalibrateApplyMode::Ask) => {
                    return Err(CliError::Usage("duplicate --ask-apply flag".to_owned()));
                }
                Some(CalibrateApplyMode::Apply) => {
                    return Err(CliError::Usage(
                        "--apply and --ask-apply cannot be combined".to_owned(),
                    ));
                }
                Some(CalibrateApplyMode::DryRun) | None => {
                    apply_mode = Some(CalibrateApplyMode::Ask);
                    index += 1;
                }
            },
            "--allow-partial" => {
                if allow_partial {
                    return Err(CliError::Usage("duplicate --allow-partial flag".to_owned()));
                }
                allow_partial = true;
                index += 1;
            }
            "--extended" => {
                if extended {
                    return Err(CliError::Usage("duplicate --extended flag".to_owned()));
                }
                extended = true;
                index += 1;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unexpected calibrate argument: {other}"
                )));
            }
        }
    }

    if service.is_some() && domain.is_some() {
        return Err(CliError::Usage(
            "--service and --domain cannot be combined".to_owned(),
        ));
    }

    Ok(CliCommand::Calibrate {
        service,
        domain,
        apply_mode: apply_mode.unwrap_or(CalibrateApplyMode::DryRun),
        allow_partial,
        extended,
    })
}

fn validate_exact_domain(value: &str) -> Result<String, CliError> {
    DomainName::parse(value)
        .map(|domain| domain.as_str().to_owned())
        .map_err(|error| CliError::Usage(format!("invalid domain: {error}")))
}

fn validate_domain(value: &str) -> Result<String, CliError> {
    // То же правило, что и domains.toml и сервис: точный домен или один
    // ведущий "*.suffix".
    canonical_domain_pattern(value)
        .map_err(|message| CliError::Usage(format!("invalid domain pattern: {message}")))
}

fn canonical_config_path(path: &str) -> Result<PathBuf, CliError> {
    std::fs::canonicalize(path)
        .map_err(|error| CliError::Usage(format!("cannot access config directory {path}: {error}")))
}

fn wire_path(path: &Path) -> Result<String, CliError> {
    let text = path
        .as_os_str()
        .to_str()
        .ok_or_else(|| CliError::Usage("config path is not valid UTF-8".to_owned()))?;
    #[cfg(windows)]
    {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return Ok(format!("\\\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return Ok(rest.to_owned());
        }
    }
    Ok(text.to_owned())
}

/// Формирует ошибку для оператора (текст) или для машины (JSON).
///
/// JSON-ошибка сохраняет ErrorPayload.code: клиенты не должны разбирать
/// текст или терять класс ошибки при выводе.
fn error_output(json: bool, code: &str, message: &str) -> String {
    if json {
        json!({"status": "error", "code": code, "message": message}).to_string()
    } else {
        message.to_owned()
    }
}

/// Текст ошибки для платформы без named-pipe IPC.
pub const NAMED_PIPE_UNAVAILABLE: &str =
    "named-pipe IPC is available only on Windows; no command reached the service";

/// Строит ошибку выполнения с тем же JSON/текстовым контрактом, что и CLI.
///
/// Используется точками входа, которые падают до транспорта (например,
/// недоверенный owner.sid): JSON-режим обязан остаться одним документом.
#[must_use]
pub fn failure(json: bool, code: &str, message: impl Into<String>) -> RunResult {
    let message = message.into();
    RunResult::failed(ExitCode::Runtime, error_output(json, code, &message))
}

/// Ошибка команды, которой нужен named pipe на платформе без него.
///
/// `--json` сохраняет машинно-читаемый контракт и здесь: plain text вместо
/// JSON сломал бы клиентов, которые разбирают stderr по коду ошибки.
#[must_use]
pub fn platform_unavailable(json: bool) -> RunResult {
    RunResult::failed(
        ExitCode::Runtime,
        error_output(json, "ipc_unavailable", NAMED_PIPE_UNAVAILABLE),
    )
}

/// Returns true when every system answer is a sinkhole address.
fn system_is_sinkhole(values: &[String]) -> bool {
    !values.is_empty()
        && values
            .iter()
            .all(|value| value == "0.0.0.0" || value.starts_with("127."))
}

/// Classifies the system-vs-DoH comparison without touching the network.
fn dns_verdict(
    system: &Result<Vec<String>, String>,
    ipv6_only: bool,
    doh: &Result<doh::DohAnswer, doh::DohError>,
) -> &'static str {
    match (system, doh) {
        (Ok(system), Ok(answer))
            if system.is_empty()
                && ipv6_only
                && answer.status == 0
                && !answer.addresses.is_empty() =>
        {
            "inconclusive"
        }
        (Err(_), Ok(answer)) if answer.status == 0 && !answer.addresses.is_empty() => "dns_blocked",
        (Ok(system), Ok(answer))
            if system.is_empty() && answer.status == 0 && !answer.addresses.is_empty() =>
        {
            "dns_blocked"
        }
        (Ok(system), Ok(answer))
            if !system.is_empty() && answer.status == 0 && !answer.addresses.is_empty() =>
        {
            let mut doh_addresses: Vec<String> =
                answer.addresses.iter().map(ToString::to_string).collect();
            doh_addresses.sort();
            doh_addresses.dedup();
            let mut system = system.clone();
            system.sort();
            if system == doh_addresses {
                "match"
            } else {
                "mismatch"
            }
        }
        (_, Ok(answer)) if answer.status == 3 => "doh_nxdomain",
        _ => "inconclusive",
    }
}

/// Runs a read-only system-vs-DoH DNS comparison.
fn run_dns_check(domain: &str, json_output: bool) -> RunResult {
    let system = (domain, 0u16)
        .to_socket_addrs()
        .map(|addresses| {
            let mut values: Vec<String> =
                addresses.map(|address| address.ip().to_string()).collect();
            values.sort();
            values.dedup();
            values
        })
        .map_err(|error| error.to_string());
    let system_had_ipv6 = system.as_ref().ok().is_some_and(|values| {
        values.iter().any(|value| {
            value
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_ipv6())
        })
    });
    let system = system.map(|values| {
        values
            .into_iter()
            .filter(|value| {
                value
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_ipv4())
            })
            .collect::<Vec<_>>()
    });
    let ipv6_only = system_had_ipv6 && system.as_ref().is_ok_and(Vec::is_empty);
    let system_sinkhole = system
        .as_ref()
        .is_ok_and(|values| system_is_sinkhole(values));
    let doh_answer = doh::query_a(domain, Duration::from_secs(6));

    let system_addresses = system.clone().unwrap_or_default();
    let mut doh_addresses: Vec<String> = doh_answer
        .as_ref()
        .map(|answer| answer.addresses.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    doh_addresses.sort();
    doh_addresses.dedup();
    let verdict_system = if system_sinkhole {
        Ok(Vec::new())
    } else {
        system.clone()
    };
    let verdict = dns_verdict(&verdict_system, ipv6_only, &doh_answer);

    let system_error = system.err();
    let doh_error = doh_answer.as_ref().err().map(ToString::to_string);
    let document = json!({
        "domain": domain,
        "system": {
            "addresses": system_addresses,
            "error": system_error,
            "ipv6_only": ipv6_only,
            "sinkhole": system_sinkhole,
        },
        "doh": {
            "status": doh_answer.as_ref().ok().map(|answer| answer.status),
            "addresses": doh_addresses,
            "min_ttl": doh_answer.as_ref().ok().and_then(|answer| answer.min_ttl),
            "error": doh_error,
        },
        "verdict": verdict,
    });

    let output = if json_output {
        document.to_string()
    } else {
        let system_text = if let Some(error) = document["system"]["error"].as_str() {
            format!("error: {error}")
        } else {
            document["system"]["addresses"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        let doh_text = if let Some(error) = document["doh"]["error"].as_str() {
            format!("error: {error}")
        } else {
            document["doh"]["addresses"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        let note = if verdict == "mismatch" {
            "note: address sets differ; CDNs may return different edges\n"
        } else {
            ""
        };
        format!(
            "domain: {domain}\nsystem: {system_text}\ndoh: {doh_text}\nverdict: {verdict}\n{note}"
        )
    };
    RunResult::ok(ExitCode::Ok, output)
}

/// Возвращает справку с реализованными и явно помеченными отложенными командами.
///
/// Справка также фиксирует контракт потоков: результаты в stdout, ошибки и
/// предупреждения в stderr, коды выхода 0/1/2.
#[must_use]
pub fn render_help() -> String {
    "AdaptiveDPI commands (exit codes: 0 ok, 1 runtime, 2 usage):
  --json                     one JSON document per run
  status

  doctor                     reads a DoctorReport from the service
  doctor --local             local probes; cannot verify fail-open or a loaded driver
  doctor --issue             redacted Markdown doctor summary safe for GitHub Issues
  config validate <dir>      local schema and semantic validation
  config apply <dir>         validate locally, then apply through the installed service
  config apply <dir> --expected-version <n>
                             apply only if the stored version is still <n>
  config preview <dir>      show the expected version and whether a restart is required
  dns check <domain>         compare the system resolver with DoH; changes nothing
                             mismatch means answer sets differ (CDN/round-robin),
                             not necessarily a block
  diagnose <domain>          read-only DPI detector (DNS vs DoH, TCP/443, TLS/SNI)
  diagnose --suite           read-only DPI suite across control and key services
  calibrate [--service youtube|discord|roblox|x|all] [--domain <host>] [--apply|--ask-apply] [--allow-partial] [--extended]
                             active strategy calibration via SetTestOverride; --apply updates domains.toml,
                             --ask-apply prompts before applying discovered strategies,
                             --extended probes the extended Phase-2 candidate pool enabled in the service
  clash patch <input.yaml> -o <output.yaml> [--domains <domains.toml>]
                             idempotently insert DIRECT rules for AdaptiveDPI domains at the top of rules:

  domains list
  domains list --selection [--offset N] [--limit N]
                             full selection state with traffic, paginated (limit 1..=64)
  domains add <domain>       exact domain or canonical *.suffix pattern;
                             installed service rejects mutations (use config apply)
  domains remove <domain>    installed service rejects mutations (use config apply)
  pause
  resume
  auto-switch enable         explicit admin gate: record handshake outcomes
  auto-switch disable        stop adaptive switching without changing config
  log-tail [lines]
  shutdown

Service management (local; no IPC):
  autostart status|enable|disable [--json]  Manage delayed autostart (administrator)
  voice enable|disable [--json]             Toggle [voice] UDP contour in service.toml (administrator)
  install                    run from the portable package directory containing
                             adpi-service.exe and service.toml/domains.toml/strategies.toml;
                             registers a demand-start service
  start                      start the installed AdaptiveDPI service
  stop                       stop the installed AdaptiveDPI service
  uninstall                  stop and remove only the recorded AdaptiveDPI install

Elevation:
  Mutating commands (install, start, stop, uninstall, config apply, calibrate,
  domains add/remove, pause, resume, auto-switch enable/disable, shutdown)
  require administrator rights.
  IPC mutating commands also require the IPC client to be a member of Administrators.
  Owning the pipe is not enough: a non-admin owner stays read-only and
  receives access_denied. Read-only commands: status, doctor,
  config validate, dns check, diagnose, domains list, log-tail.

Service composition:
  The production data path attaches the packet pipeline when the install root
  contains WinDivert.dll and WinDivert64.sys. Control-only diagnostics and a
  standalone service without those files keep pipeline=control_only or
  not_attached. The installed service uses FileConfigStore: domains add/remove
  are rejected with config_store_authoritative.
  Edit the TOML configs and run config apply.

Signed releases (GitHub):
  update --check             verify the signed release without installing it
  update --setup             download and verify the full-app setup installer
  update --recover           recover a local update interrupted before file changes
  update                     install the signed release from GitHub

Clash Verge integration:
  clash status [--profile <path>]
                             inspect AdaptiveDPI managed block without printing secrets
  clash patch [--profile <path>] [--config-dir <path>] [--services <csv>]
                             insert or update AdaptiveDPI fallback group and rules (YouTube excluded by default)
  clash restore [--profile <path>] [--from-backup]
                             remove the managed block or restore .adpi-backup

Output: results go to stdout and errors or config warnings go to stderr.
Doctor reports stay on stdout for every verdict. JSON errors keep their code:
{\"status\":\"error\",\"code\":\"...\",\"message\":\"...\"}.
"
    .to_owned()
}

impl Cli {
    /// Преобразует команду в IPC Request.
    pub fn to_request(&self) -> Result<Request, CliError> {
        let command = match &self.command {
            CliCommand::Status => Command::Status,
            CliCommand::Doctor | CliCommand::DoctorIssue => Command::Doctor,
            CliCommand::ConfigValidate(_)
            | CliCommand::ConfigApply(_)
            | CliCommand::ConfigApplyChecked { .. }
            | CliCommand::ConfigPreview(_)
            | CliCommand::DnsCheck(_)
            | CliCommand::Diagnose(_)
            | CliCommand::DiagnoseSuite
            | CliCommand::Calibrate { .. }
            | CliCommand::Help => {
                return Err(CliError::Usage(
                    "command requires local validation or has no IPC request".to_owned(),
                ))
            }
            CliCommand::DomainsList => Command::Domains(DomainCommand::List),
            CliCommand::DomainsListSelection { offset, limit } => {
                Command::Domains(DomainCommand::ListSelection {
                    offset: *offset,
                    limit: *limit,
                })
            }
            CliCommand::DomainsAdd(domain) => Command::Domains(DomainCommand::Add(domain.clone())),
            CliCommand::DomainsRemove(domain) => {
                Command::Domains(DomainCommand::Remove(domain.clone()))
            }
            CliCommand::Pause => Command::Pause,
            CliCommand::Resume => Command::Resume,
            CliCommand::AutoSwitch { enabled } => Command::AutoSwitch { enabled: *enabled },
            CliCommand::Probe(domain) => Command::Probe(domain.clone()),
            CliCommand::LogTail(lines) => Command::LogTail { lines: *lines },
            CliCommand::Shutdown => Command::Shutdown,
            CliCommand::Autostart(_)
            | CliCommand::Voice { .. }
            | CliCommand::Install
            | CliCommand::Start
            | CliCommand::Stop
            | CliCommand::Uninstall
            | CliCommand::Update { .. }
            | CliCommand::UpdateSetup
            | CliCommand::UpdateRecover
            | CliCommand::UpdateApplyStaged(_)
            | CliCommand::Clash(_)
            | CliCommand::ClashPatch { .. } => {
                return Err(CliError::Usage("command has no IPC request".to_owned()))
            }
        };
        Ok(Request {
            version: PROTOCOL_VERSION,
            request_id: REQUEST_ID,
            command,
        })
    }
}

/// Выполняет CLI-команду через переданный транспорт и возвращает код.
pub fn run_with_transport(cli: &Cli, transport: &mut dyn IpcTransport) -> ExitCode {
    run_with_streams(cli, transport).code
}

/// Выполняет команду и возвращает код со слитым выводом.
pub fn run_with_output(cli: &Cli, transport: &mut dyn IpcTransport) -> (ExitCode, String) {
    run_with_streams(cli, transport).into_output()
}

/// Выполняет команду с бюджетом ответа по умолчанию.
pub fn run_with_streams(cli: &Cli, transport: &mut dyn IpcTransport) -> RunResult {
    run_with_streams_timeout(cli, transport, IPC_RESPONSE_TIMEOUT)
}

/// Выполняет команду с явным бюджетом ожидания сервиса.
///
/// Бюджет передаётся транспорту через
/// [`IpcTransport::recv_frame_until`]; транспорт с блокирующим чтением обязан
/// ограничить системный read тем же deadline.
pub fn run_with_streams_timeout(
    cli: &Cli,
    transport: &mut dyn IpcTransport,
    budget: Duration,
) -> RunResult {
    if cli.local {
        // Локальный режим не должен молча уходить в IPC: либо doctor без
        // транспорта, либо явный usage error.
        return match &cli.command {
            CliCommand::Doctor => match doctor::run(&SystemProbes::discover(), cli.json) {
                Ok((code, output)) => RunResult::ok(code, output),
                Err(error) => RunResult::failed(
                    ExitCode::Runtime,
                    error_output(
                        cli.json,
                        "doctor_report_failed",
                        &format!("doctor report failed: {error}"),
                    ),
                ),
            },
            CliCommand::DoctorIssue => {
                let (code, output) = doctor::run_issue(&SystemProbes::discover());
                RunResult::ok(code, output)
            }
            _ => RunResult::failed(
                ExitCode::Usage,
                error_output(
                    cli.json,
                    "usage",
                    "--local is only valid for the doctor command",
                ),
            ),
        };
    }

    if let CliCommand::Help = &cli.command {
        return RunResult::ok(ExitCode::Ok, render_help());
    }
    if let CliCommand::Autostart(_enable) = cli.command {
        #[cfg(windows)]
        {
            use adpi_win::service_manager::{ServiceControlError, ServiceStartMode};
            use adpi_win::service_manager_windows::service_autostart;
            return match service_autostart(_enable) {
                Ok(mode) => {
                    let result = serde_json::json!({
                        "start_mode": mode,
                        "enabled": mode == ServiceStartMode::DelayedAuto,
                    });
                    let output = if cli.json {
                        result.to_string()
                    } else {
                        format!("SCM start mode: {}", mode.label())
                    };
                    RunResult::ok(ExitCode::Ok, output)
                }
                Err(error) => {
                    let code = match error {
                        ServiceControlError::AdminRequired => "admin_required",
                        ServiceControlError::NotFound => "service_not_installed",
                        _ => "scm_error",
                    };
                    failure(cli.json, code, error.to_string())
                }
            };
        }
        #[cfg(not(windows))]
        return platform_unavailable(cli.json);
    }
    if let CliCommand::Voice { enable } = cli.command {
        return voice::run(enable, cli.json);
    }
    if matches!(
        &cli.command,
        CliCommand::Update { .. }
            | CliCommand::UpdateSetup
            | CliCommand::UpdateRecover
            | CliCommand::UpdateApplyStaged(_)
    ) {
        #[cfg(windows)]
        {
            return update::production::run(&cli.command, cli.json);
        }
        #[cfg(not(windows))]
        {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(
                    cli.json,
                    "update_unavailable",
                    "updates are supported only on Windows builds",
                ),
            );
        }
    }

    if let CliCommand::Clash(action) = &cli.command {
        return clash::run(action, cli.json);
    }
    if let CliCommand::ClashPatch {
        input,
        output,
        domains,
    } = &cli.command
    {
        return clash::run_patch(input, output, domains.as_deref(), cli.json);
    }

    if let CliCommand::DnsCheck(domain) = &cli.command {
        return run_dns_check(domain, cli.json);
    }
    if let CliCommand::Diagnose(domain) = &cli.command {
        return diagnose::run(domain, cli.json);
    }
    if matches!(&cli.command, CliCommand::DiagnoseSuite) {
        let format = if cli.json {
            diagnose::OutputFormat::Json
        } else {
            diagnose::OutputFormat::Text
        };
        return diagnose::run_suite(format, transport, budget);
    }
    if let CliCommand::Calibrate {
        service,
        domain,
        apply_mode,
        allow_partial,
        extended,
    } = &cli.command
    {
        if cli.json && *apply_mode == CalibrateApplyMode::Ask {
            return RunResult::failed(
                ExitCode::Usage,
                error_output(
                    cli.json,
                    "usage",
                    "--ask-apply cannot be combined with --json",
                ),
            );
        }
        let target = match (service.as_deref(), domain.as_deref()) {
            (Some(name), None) => {
                let svc = calibrate::CalibrateService::parse_arg(name)
                    .unwrap_or(calibrate::CalibrateService::All);
                calibrate::CalibrateTarget::Service(svc)
            }
            (None, Some(host)) => calibrate::CalibrateTarget::Domain(host.to_owned()),
            (None, None) => calibrate::CalibrateTarget::Service(calibrate::CalibrateService::All),
            (Some(_), Some(_)) => {
                return RunResult::failed(
                    ExitCode::Usage,
                    error_output(
                        cli.json,
                        "usage",
                        "--service and --domain cannot be combined",
                    ),
                );
            }
        };
        let format = if cli.json {
            diagnose::OutputFormat::Json
        } else {
            diagnose::OutputFormat::Text
        };
        let apply_mode = match apply_mode {
            CalibrateApplyMode::DryRun => calibrate::ApplyMode::DryRun,
            CalibrateApplyMode::Apply => calibrate::ApplyMode::Apply,
            CalibrateApplyMode::Ask => calibrate::ApplyMode::Ask,
        };
        return calibrate::run(
            &target,
            apply_mode,
            *allow_partial,
            *extended,
            format,
            transport,
            budget,
        );
    }

    if let CliCommand::ConfigValidate(path)
    | CliCommand::ConfigApply(path)
    | CliCommand::ConfigApplyChecked { path, .. }
    | CliCommand::ConfigPreview(path) = &cli.command
    {
        let canonical = match canonical_config_path(path) {
            Ok(path) => path,
            Err(error) => {
                return RunResult::failed(
                    ExitCode::Usage,
                    error_output(cli.json, "usage", &error.to_string()),
                )
            }
        };
        let warnings = match validate_local_config(&canonical) {
            Ok(warnings) => warnings,
            Err(error) => {
                return RunResult::failed(
                    ExitCode::Usage,
                    error_output(cli.json, "invalid_config", &error.to_string()),
                )
            }
        };
        if matches!(&cli.command, CliCommand::ConfigValidate(_)) {
            let mut result = RunResult::ok(ExitCode::Ok, render_valid_config(&warnings, cli.json));
            if !cli.json {
                result.stderr = config_warning_text(&warnings);
            }
            return result;
        }
        let wire = match wire_path(&canonical) {
            Ok(path) => path,
            Err(error) => {
                return RunResult::failed(
                    ExitCode::Usage,
                    error_output(cli.json, "usage", &error.to_string()),
                )
            }
        };
        let config_command = match &cli.command {
            CliCommand::ConfigPreview(_) => ConfigCommand::Preview(wire),
            CliCommand::ConfigApplyChecked {
                expected_version, ..
            } => ConfigCommand::ApplyChecked {
                path: wire,
                expected_version: *expected_version,
            },
            _ => ConfigCommand::Apply(wire),
        };
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: REQUEST_ID,
            command: Command::Config(config_command),
        };
        let deadline = Instant::now() + budget;
        return match exchange(&request, transport, deadline, budget) {
            Ok(value) => {
                let warnings = merge_service_warnings(warnings, &value);
                if cli.json {
                    return RunResult::ok(
                        ExitCode::Ok,
                        attach_config_warnings(value, &warnings).to_string(),
                    );
                }
                let mut result =
                    RunResult::ok(ExitCode::Ok, render_success(&cli.command, &value, false));
                result.stderr = config_warning_text(&warnings);
                result
            }
            Err(failure) => RunResult::failed(
                failure.code,
                failure.render_with_warnings(cli.json, &warnings),
            ),
        };
    }

    let request = match cli.to_request() {
        Ok(request) => request,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Usage,
                error_output(cli.json, "usage", &error.to_string()),
            )
        }
    };
    let deadline = Instant::now() + budget;
    let value = match exchange(&request, transport, deadline, budget) {
        Ok(value) => value,
        Err(failure) => return RunResult::failed(failure.code, failure.render(cli.json)),
    };

    if matches!(&cli.command, CliCommand::Doctor) {
        return render_doctor_response(value, cli.json);
    }
    if matches!(&cli.command, CliCommand::DoctorIssue) {
        return match doctor::run_ipc_issue(value) {
            Ok((code, output)) => RunResult::ok(code, output),
            Err(error) => {
                let message = format!(
                    "service doctor response does not match the DoctorReport schema ({error}); run 'adpi doctor --local --issue' for read-only probes"
                );
                RunResult::failed(
                    ExitCode::Runtime,
                    error_output(cli.json, "doctor_schema_mismatch", &message),
                )
            }
        };
    }
    RunResult::ok(ExitCode::Ok, render_success(&cli.command, &value, cli.json))
}

/// Переводит ответ сервиса на doctor в отчёт, вердикт и exit code.
///
/// Контракт потребителя: Command::Doctor обязан вернуть ровно
/// сериализованный DoctorReport. Если форма не совпала, CLI возвращает
/// ошибку схемы, а не печатает чужой JSON как диагноз.
fn render_doctor_response(value: Value, json: bool) -> RunResult {
    match doctor::run_ipc(value, json) {
        Ok((code, output)) => RunResult::ok(code, output),
        Err(error) => {
            let message = format!(
                "service doctor response does not match the DoctorReport schema ({error}); run 'adpi doctor --local' for read-only probes"
            );
            RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "doctor_schema_mismatch", &message),
            )
        }
    }
}

/// Отправляет запрос и ждёт ответ до deadline.
///
/// Таймаут отделён от ошибки транспорта: команда могла быть
/// выполнена или ещё выполняться, поэтому сообщение не обещает
/// отсутствие эффекта.
fn exchange(
    request: &Request,
    transport: &mut dyn IpcTransport,
    deadline: Instant,
    budget: Duration,
) -> Result<Value, CliFailure> {
    let request_json = request.to_json().map_err(|error| {
        CliFailure::new(
            ExitCode::Usage,
            "invalid_request",
            format!("cannot encode request: {error}"),
        )
    })?;
    let frame = encode_frame(request_json.as_bytes()).map_err(|error| {
        CliFailure::new(
            ExitCode::Usage,
            "invalid_request",
            format!("cannot encode request frame: {error}"),
        )
    })?;
    transport.send_frame(&frame).map_err(|error| {
        if matches!(error, ProtocolError::Closed) {
            return CliFailure::new(
                ExitCode::Runtime,
                "transport_closed",
                "IPC transport is closed: the AdaptiveDPI service is not reachable",
            );
        }
        CliFailure::new(
            ExitCode::Runtime,
            "transport",
            format!("cannot send request: {error}"),
        )
    })?;

    let response = match transport.recv_frame_until(deadline).map_err(|error| {
        CliFailure::new(
            ExitCode::Runtime,
            "transport",
            format!("IPC receive failed: {error}"),
        )
    })? {
        RecvFrame::Frame(frame) => {
            let payload = decode_frame(&frame).map_err(|error| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "protocol",
                    format!("invalid IPC response frame: {error}"),
                )
            })?;
            let text = std::str::from_utf8(payload).map_err(|error| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "protocol",
                    format!("IPC response is not UTF-8: {error}"),
                )
            })?;
            let response = Response::from_json(text).map_err(|error| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "protocol",
                    format!("invalid IPC response: {error}"),
                )
            })?;
            response.expect_for(request.request_id).map_err(|error| {
                CliFailure::new(
                    ExitCode::Runtime,
                    "request_mismatch",
                    format!("unexpected response: {error}"),
                )
            })?
        }
        RecvFrame::WouldBlock => {
            let message = format!(
                "timed out after {budget:?} waiting for the service; the command outcome is unknown, check 'adpi status' before retrying"
            );
            return Err(CliFailure::new(ExitCode::Runtime, "timeout", message));
        }
        RecvFrame::Closed => {
            return Err(CliFailure::new(
                ExitCode::Runtime,
                "transport_closed",
                "IPC transport is closed: the AdaptiveDPI service is not reachable",
            ))
        }
    };

    response
        .result
        .map_err(|payload| CliFailure::new(ExitCode::Runtime, &payload.code, payload.message))
}

fn render_valid_config(warnings: &[ConfigWarning], json: bool) -> String {
    if json {
        return json!({"status": "valid", "warnings": warnings}).to_string();
    }
    "configuration valid\n".to_owned()
}

/// Adds the warnings the service attached to a config-apply response.
///
/// Local validation and the service both report warnings. A service-side one
/// says that the capture filter changed and only a restart installs it, so the
/// operator must see it instead of a silent applied=true.
fn merge_service_warnings(local: Vec<ConfigWarning>, value: &Value) -> Vec<ConfigWarning> {
    let mut merged = local;
    let Some(entries) = value.get("warnings").and_then(Value::as_array) else {
        return merged;
    };
    for entry in entries {
        let Some(code) = entry.get("code").and_then(Value::as_str) else {
            continue;
        };
        let Some(message) = entry.get("message").and_then(Value::as_str) else {
            continue;
        };
        if merged
            .iter()
            .any(|warning| warning.code == code && warning.message == message)
        {
            continue;
        }
        merged.push(ConfigWarning::new(code, message));
    }
    merged
}

fn config_warning_text(warnings: &[ConfigWarning]) -> String {
    let mut text = String::new();
    for warning in warnings {
        text.push_str(&format!("warning: {}: {}\n", warning.code, warning.message));
    }
    text
}

fn validate_local_config(path: &Path) -> Result<Vec<ConfigWarning>, ConfigError> {
    let (bundle, mut warnings) = ConfigBundle::load_with_warnings(path)?;
    warnings.extend(validate_bundle(&bundle).map_err(ConfigError::Validation)?);
    Ok(warnings)
}

fn push_field(text: &mut String, key: &str, value: &Value) {
    let rendered = match value {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    };
    text.push_str(&format!("{key}: {rendered}\n"));
}

fn render_success(command: &CliCommand, value: &Value, json: bool) -> String {
    if json {
        return value.to_string();
    }
    render_text(command, value)
}

fn render_status(value: &Value, text: &mut String) {
    for key in [
        "service",
        "version",
        "state",
        "paused",
        "uptime_secs",
        "domains",
        "ipc_requests",
        "windivert",
        "pipeline",
        "applied",
        "fatal",
        "pipeline_version",
        "dns_fallback",
        "skipped_rules",
        "rule_counts",
        "maintenance_scope",
    ] {
        if let Some(field) = value.get(key) {
            push_field(text, key, field);
        }
    }
    render_config(value, text);
    render_selection(value, text);
    render_dns_pin(value, text);
}

/// Renders the last hosts-pin pass without raw JSON.
fn render_dns_pin(value: &Value, text: &mut String) {
    let Some(pin) = value.get("dns_pin").filter(|pin| pin.is_object()) else {
        return;
    };
    let enabled = pin.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let mode = pin.get("mode").and_then(Value::as_str).unwrap_or("unknown");
    let refresh = pin
        .get("refresh_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let verify = pin
        .get("verify")
        .and_then(Value::as_bool)
        .map_or("unknown".to_owned(), |verify| verify.to_string());
    let auto = pin.get("auto").and_then(Value::as_bool).unwrap_or(false);
    let static_count = pin
        .get("static_hosts")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let hosts = pin
        .get("hosts")
        .and_then(Value::as_array)
        .map(|hosts| {
            hosts
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    text.push_str(&format!(
        "dns_pin: mode={mode} enabled={enabled} auto={auto} verify={verify} static={static_count} refresh_seconds={refresh} hosts=[{hosts}]\n"
    ));
    if let Some(map) = pin.get("static_hosts").and_then(Value::as_object) {
        if !map.is_empty() {
            let entries: Vec<String> = map
                .iter()
                .filter_map(|(name, address)| {
                    address.as_str().map(|address| format!("{name}={address}"))
                })
                .collect();
            text.push_str(&format!("dns_pin_static: {}\n", entries.join(",")));
        }
    }
    let Some(last) = pin.get("last").filter(|last| last.is_object()) else {
        text.push_str("dns_pin_last: none\n");
        return;
    };
    let count = |key: &str| last.get(key).and_then(Value::as_u64).unwrap_or(0);
    let changed = last
        .get("changed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    text.push_str(&format!(
        "dns_pin_last: checked={} pinned={} failed={} changed={changed} at_unix={}\n",
        count("checked"),
        count("pinned"),
        count("failed"),
        count("at_unix"),
    ));
}

/// Рендерит наблюдаемое состояние конфигурации и поддерживает старые отчёты.
fn render_config(value: &Value, text: &mut String) {
    let Some(config) = value.get("config").filter(|config| config.is_object()) else {
        return;
    };
    let storage = config
        .get("storage")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match config.get("version").and_then(Value::as_u64) {
        Some(version) => {
            text.push_str(&format!("config: storage={storage} version={version}\n"));
        }
        None => text.push_str(&format!("config: storage={storage}\n")),
    }
    for key in [
        "state",
        "persisted_version",
        "active_version",
        "restart_required",
        "failure",
    ] {
        if let Some(field) = config.get(key).filter(|field| !field.is_null()) {
            push_field(text, &format!("config.{key}"), field);
        }
    }
}

/// Рендерит активную стратегию и причину последней смены по доменам.
fn render_selection(value: &Value, text: &mut String) {
    let Some(selection) = value
        .get("selection")
        .filter(|selection| selection.is_object())
    else {
        return;
    };
    let auto_switch = selection
        .get("auto_switch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    text.push_str(&format!("selection: auto_switch={auto_switch}\n"));
    let Some(domains) = selection.get("domains").and_then(Value::as_array) else {
        return;
    };
    for domain in domains {
        let name = domain
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        // None means "no strategy latched yet", not "direct": do not invent
        // a decision the selector never made.
        let active = domain
            .get("active_strategy")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let reason = domain
            .get("last_switch_reason")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let switches = domain.get("switches").and_then(Value::as_u64).unwrap_or(0);
        text.push_str(&format!(
            "  {name}: strategy={active} last_switch_reason={reason} switches={switches}\n"
        ));
    }
}

fn render_domains(value: &Value, text: &mut String) {
    let Some(domains) = value.get("domains").and_then(Value::as_array) else {
        return;
    };
    let count = value
        .get("count")
        .and_then(Value::as_u64)
        .unwrap_or(domains.len() as u64);
    text.push_str(&format!("domains ({count}):\n"));
    for domain in domains {
        if let Some(domain) = domain.as_str() {
            text.push_str(&format!("  - {domain}\n"));
        }
    }
}

fn render_selection_export(value: &Value, text: &mut String) {
    let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
    let returned = value.get("returned").and_then(Value::as_u64).unwrap_or(0);
    let offset = value.get("offset").and_then(Value::as_u64).unwrap_or(0);
    match value.get("next_offset").and_then(Value::as_u64) {
        Some(next) => text.push_str(&format!(
            "selection entries {offset}..{} of {total} (next offset {next}):\n",
            offset.saturating_add(returned)
        )),
        None => text.push_str(&format!(
            "selection entries {offset}..{} of {total}:\n",
            offset.saturating_add(returned)
        )),
    }
    if let Some(entries) = value.get("entries").and_then(Value::as_array) {
        for entry in entries {
            let domain = entry.get("domain").and_then(Value::as_str).unwrap_or("?");
            // None means "no strategy latched yet", not "direct": do not
            // invent a decision the selector never made.
            let active = entry
                .get("active_strategy")
                .and_then(Value::as_str)
                .unwrap_or("-");
            text.push_str(&format!("  {domain}: {active}"));
            // A JSON null is "never measured", not a measured zero: never
            // render it as 0B, or the operator cannot tell them apart.
            if let Some(traffic) = entry.get("traffic").filter(|traffic| !traffic.is_null()) {
                let server = traffic
                    .get("server_bytes_after_hello")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let client = traffic
                    .get("client_bytes_after_hello")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let attribution = traffic
                    .get("attribution")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                text.push_str(&format!(
                    " [{attribution} server={server}B client={client}B]"
                ));
            } else {
                text.push_str(" [traffic n/a]");
            }
            text.push('\n');
        }
    }
    if let Some(unavailable) = value.get("unavailable").and_then(Value::as_array) {
        if !unavailable.is_empty() {
            let names = unavailable
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!("unavailable: {names}\n"));
        }
    }
}

fn render_log_tail(value: &Value, text: &mut String) {
    let Some(lines) = value.get("lines").and_then(Value::as_array) else {
        return;
    };
    if lines.is_empty() {
        let stored = value.get("available").and_then(Value::as_u64).unwrap_or(0);
        text.push_str(&format!("no log lines requested ({stored} stored)\n"));
        return;
    }
    for line in lines {
        if let Some(line) = line.as_str() {
            text.push_str(&format!("  {line}\n"));
        }
    }
}

fn render_config_preview(value: &Value, text: &mut String) {
    for key in [
        "expected_version",
        "changed",
        "restart_required",
        "invalidates_learned_state",
    ] {
        if let Some(field) = value.get(key) {
            push_field(text, key, field);
        }
    }
    if let Some(diff) = value.get("diff").and_then(Value::as_object) {
        let mut any = false;
        for key in [
            "service_changes",
            "strategies_added",
            "strategies_removed",
            "strategies_modified",
            "domains_added",
            "domains_removed",
            "domains_modified",
            "ip_rules_added",
            "ip_rules_removed",
            "ip_rules_modified",
        ] {
            if let Some(items) = diff.get(key).and_then(Value::as_array) {
                if !items.is_empty() {
                    any = true;
                    let joined: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                    text.push_str(&format!(
                        "{key} ({}): {}\n",
                        joined.len(),
                        joined.join(", ")
                    ));
                }
            }
        }
        if !any {
            text.push_str("diff: no semantic changes\n");
        }
    }
    if value
        .get("invalidates_learned_state")
        .and_then(Value::as_bool)
        == Some(true)
    {
        text.push_str("note: applying this config invalidates learned state\n");
    }
}

fn render_text(command: &CliCommand, value: &Value) -> String {
    let mut text = String::new();
    match command {
        CliCommand::Status | CliCommand::Pause | CliCommand::Resume => {
            render_status(value, &mut text);
        }
        CliCommand::AutoSwitch { .. } => {
            if let Some(enabled) = value.get("auto_switch").and_then(Value::as_bool) {
                text.push_str(&format!("auto_switch: {enabled}\n"));
            }
            render_selection(value, &mut text);
        }
        CliCommand::DomainsList | CliCommand::DomainsAdd(_) | CliCommand::DomainsRemove(_) => {
            render_domains(value, &mut text);
        }
        CliCommand::DomainsListSelection { .. } => render_selection_export(value, &mut text),
        CliCommand::LogTail(_) => render_log_tail(value, &mut text),
        CliCommand::ConfigPreview(_) => render_config_preview(value, &mut text),
        CliCommand::Probe(_) => {
            for key in ["domain", "strategy", "reason"] {
                if let Some(field) = value.get(key) {
                    push_field(&mut text, key, field);
                }
            }
        }
        CliCommand::Shutdown => text.push_str("shutdown requested\n"),
        _ => {}
    }
    if text.is_empty() {
        // Неизвестная форма ответа: лучше честный JSON, чем пустота.
        return serde_json::to_string_pretty(value).unwrap_or_else(|_| "ok".to_owned());
    }
    text
}

/// Неизменяемый безопасный план установки только AdaptiveDPI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceInstallPlan;

impl Default for ServiceInstallPlan {
    fn default() -> Self {
        Self
    }
}

impl ServiceInstallPlan {
    /// Имя службы.
    #[must_use]
    pub const fn service_name(&self) -> &'static str {
        "AdaptiveDPI"
    }

    /// Demand start без autostart.
    #[must_use]
    pub const fn demand_start(&self) -> bool {
        true
    }

    /// Установщик поддерживает opt-in установку WinDivert из проверенного ZIP.
    ///
    /// Автоматически WinDivert не устанавливается: нужен явный
    /// `ADPI_WINDIVERT_PACKAGE`.
    #[must_use]
    pub const fn installs_windivert(&self) -> bool {
        true
    }

    /// По умолчанию WinDivert не трогается.
    #[must_use]
    pub const fn installs_windivert_by_default(&self) -> bool {
        false
    }

    /// Человекочитаемое описание безопасного плана.
    #[must_use]
    pub const fn render(&self) -> &'static str {
        "install plan: AdaptiveDPI from the portable package; demand start; WinDivert only from an opt-in verified ZIP"
    }

    /// Возвращает канонический локальный endpoint для SID владельца.
    ///
    /// Сервис, установщик и CLI используют один источник имени канала;
    /// вычисление имени из токена процесса запрещено.
    pub fn pipe_endpoint(
        &self,
        owner_sid: &str,
    ) -> Result<adpi_ipc::LocalEndpoint, adpi_ipc::AclError> {
        adpi_ipc::LocalEndpoint::new(owner_sid)
    }
}

/// Неизменяемый безопасный план удаления только AdaptiveDPI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceUninstallPlan;

impl ServiceUninstallPlan {
    /// Имя службы.
    #[must_use]
    pub const fn service_name(&self) -> &'static str {
        "AdaptiveDPI"
    }

    /// Удаляет только записанные этой установкой WinDivert-файлы; чужие
    /// сохраняются.
    #[must_use]
    pub const fn removes_windivert(&self) -> bool {
        true
    }

    /// Чужие WinDivert-компоненты не удаляются.
    #[must_use]
    pub const fn removes_foreign_windivert(&self) -> bool {
        false
    }

    /// Не удалять zapret/winws.
    #[must_use]
    pub const fn removes_zapret(&self) -> bool {
        false
    }

    /// Не менять маршруты.
    #[must_use]
    pub const fn removes_routes(&self) -> bool {
        false
    }

    /// Не менять DNS.
    #[must_use]
    pub const fn removes_dns(&self) -> bool {
        false
    }

    /// Человекочитаемое описание безопасного плана.
    #[must_use]
    pub const fn render(&self) -> &'static str {
        "uninstall plan: recorded AdaptiveDPI installation and recorded WinDivert files only; zapret/routes/DNS unchanged"
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    fn answer(status: u16, addresses: &[&str]) -> doh::DohAnswer {
        doh::DohAnswer {
            status,
            addresses: addresses
                .iter()
                .map(|value| value.parse().expect("IPv4"))
                .collect(),
            min_ttl: Some(60),
        }
    }

    #[test]
    fn classifies_system_and_doh_outcomes() {
        assert!(system_is_sinkhole(&["0.0.0.0".to_owned()]));
        assert!(system_is_sinkhole(&[
            "0.0.0.0".to_owned(),
            "127.0.0.1".to_owned()
        ]));
        assert!(!system_is_sinkhole(&["192.0.2.1".to_owned()]));
        assert!(!system_is_sinkhole(&[]));

        let blocked = dns_verdict(&Ok(Vec::new()), false, &Ok(answer(0, &["192.0.2.1"])));
        assert_eq!(blocked, "dns_blocked");

        let errored = dns_verdict(
            &Err("nxdomain".to_owned()),
            false,
            &Ok(answer(0, &["192.0.2.1"])),
        );
        assert_eq!(errored, "dns_blocked");

        let ipv6_only = dns_verdict(&Ok(Vec::new()), true, &Ok(answer(0, &["192.0.2.1"])));
        assert_eq!(ipv6_only, "inconclusive");

        let same = dns_verdict(
            &Ok(vec!["192.0.2.1".to_owned()]),
            false,
            &Ok(answer(0, &["192.0.2.1"])),
        );
        assert_eq!(same, "match");

        let duplicate = dns_verdict(
            &Ok(vec!["192.0.2.1".to_owned()]),
            false,
            &Ok(answer(0, &["192.0.2.1", "192.0.2.1"])),
        );
        assert_eq!(
            duplicate, "match",
            "duplicate DoH answers must compare as a set"
        );

        let different = dns_verdict(
            &Ok(vec!["198.51.100.1".to_owned()]),
            false,
            &Ok(answer(0, &["192.0.2.1"])),
        );
        assert_eq!(different, "mismatch");

        let nxdomain = dns_verdict(
            &Ok(vec!["198.51.100.1".to_owned()]),
            false,
            &Ok(answer(3, &[])),
        );
        assert_eq!(nxdomain, "doh_nxdomain");

        let failed = dns_verdict(
            &Ok(vec!["198.51.100.1".to_owned()]),
            false,
            &Err(doh::DohError::InvalidJson),
        );
        assert_eq!(failed, "inconclusive");
    }
}

#[cfg(test)]
mod render_tests {
    use super::{render_selection, render_selection_export, render_status};
    use serde_json::json;

    #[test]
    fn selection_export_text_keeps_unknown_traffic_apart_from_a_measured_zero() {
        let value = json!({
            "total": 2,
            "offset": 0,
            "returned": 2,
            "next_offset": null,
            "entries": [
                {"domain": "a.example", "active_strategy": "split", "traffic": null},
                {"domain": "b.example", "active_strategy": "split",
                 "traffic": {"attribution": "attributed", "client_bytes_after_hello": 0,
                             "server_bytes_after_hello": 0}},
            ],
            "unavailable": [],
        });
        let mut text = String::new();
        render_selection_export(&value, &mut text);
        let unknown = text
            .lines()
            .find(|line| line.contains("a.example"))
            .expect("row");
        assert!(unknown.contains("traffic n/a"), "{unknown}");
        assert!(
            !unknown.contains("0B"),
            "unknown traffic must not look measured: {unknown}"
        );
        let zero = text
            .lines()
            .find(|line| line.contains("b.example"))
            .expect("row");
        assert!(zero.contains("server=0B"), "{zero}");
    }

    #[test]
    fn selection_status_text_does_not_invent_a_latched_strategy() {
        let value = json!({
            "selection": {
                "auto_switch": false,
                "domains": [{"domain": "a.example", "active_strategy": null}],
            },
        });
        let mut text = String::new();
        render_selection(&value, &mut text);
        assert!(text.contains("strategy=-"), "{text}");
        assert!(!text.contains("strategy=direct"), "{text}");
    }

    #[test]
    fn selection_export_text_does_not_invent_a_latched_strategy() {
        let value = json!({
            "total": 1,
            "offset": 0,
            "returned": 1,
            "next_offset": null,
            "entries": [{"domain": "a.example", "active_strategy": null, "traffic": null}],
            "unavailable": [],
        });
        let mut text = String::new();
        render_selection_export(&value, &mut text);
        let row = text
            .lines()
            .find(|line| line.contains("a.example"))
            .expect("row");
        assert!(!row.contains("direct"), "{row}");
        assert!(row.contains("a.example: -"), "{row}");
    }

    #[test]
    fn status_text_includes_the_hosts_pin_pass() {
        let value = json!({
            "service": "AdaptiveDPI",
            "state": "running",
            "dns_pin": {
                "enabled": true,
                "mode": "periodic",
                "hosts": ["yt3.ggpht.com"],
                "refresh_seconds": 600,
                "auto": false,
                "verify": true,
                "last": {
                    "checked": 1,
                    "pinned": 1,
                    "failed": 0,
                    "changed": true,
                    "at_unix": 1765000000_u64
                }
            }
        });
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(
            text.contains(
                "dns_pin: mode=periodic enabled=true auto=false verify=true static=0 refresh_seconds=600 hosts=[yt3.ggpht.com]"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "dns_pin_last: checked=1 pinned=1 failed=0 changed=true at_unix=1765000000"
            ),
            "{text}"
        );
    }

    #[test]
    fn status_text_says_unknown_when_the_service_does_not_report_verification() {
        let value = json!({"dns_pin": {"enabled": true, "mode": "one_shot", "hosts": []}});
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(text.contains("verify=unknown"), "{text}");
    }

    #[test]
    fn status_text_lists_static_mappings() {
        let value = json!({
            "dns_pin": {
                "enabled": true,
                "mode": "one_shot",
                "hosts": [],
                "static_hosts": {"chatgpt.com": "144.31.159.147"}
            }
        });
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(text.contains("static=1"), "{text}");
        assert!(
            text.contains("dns_pin_static: chatgpt.com=144.31.159.147"),
            "{text}"
        );
    }
    #[test]
    fn status_text_is_silent_for_a_null_pin_section() {
        let value = json!({"service": "AdaptiveDPI", "dns_pin": null});
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(!text.contains("dns_pin"), "{text}");
    }

    #[test]
    fn status_text_omits_the_static_line_for_an_empty_map() {
        let value = json!({"dns_pin": {"enabled": true, "mode": "one_shot", "static_hosts": {}}});
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(!text.contains("dns_pin_static"), "{text}");
    }

    #[test]
    fn status_text_is_silent_without_the_pin_section() {
        let value = json!({"service": "AdaptiveDPI", "state": "running"});
        let mut text = String::new();
        render_status(&value, &mut text);
        assert!(!text.contains("dns_pin"), "{text}");
    }

    #[test]
    fn config_preview_text_renders_empty_and_populated_diffs() {
        use crate::commands::render_config_preview;
        let empty = json!({
            "expected_version": 2,
            "changed": false,
            "restart_required": false,
            "invalidates_learned_state": false,
            "diff": {
                "service_changes": [],
                "strategies_added": [],
                "strategies_removed": [],
                "strategies_modified": [],
                "domains_added": [],
                "domains_removed": [],
                "domains_modified": [],
                "ip_rules_added": [],
                "ip_rules_removed": [],
                "ip_rules_modified": [],
            },
        });
        let mut empty_text = String::new();
        render_config_preview(&empty, &mut empty_text);
        assert!(empty_text.contains("expected_version: 2\n"), "{empty_text}");
        assert!(empty_text.contains("changed: false\n"), "{empty_text}");
        assert!(
            empty_text.contains("invalidates_learned_state: false\n"),
            "{empty_text}"
        );
        assert!(
            empty_text.contains("diff: no semantic changes\n"),
            "{empty_text}"
        );
        assert!(
            !empty_text.contains("note: applying this config invalidates learned state"),
            "{empty_text}"
        );

        let populated = json!({
            "expected_version": 2,
            "changed": true,
            "restart_required": true,
            "invalidates_learned_state": true,
            "diff": {
                "service_changes": ["filter.ipv6"],
                "strategies_added": ["tls_multidisorder"],
                "strategies_removed": [],
                "strategies_modified": ["tls_split"],
                "domains_added": ["youtube.com"],
                "domains_removed": ["example.com"],
                "domains_modified": [],
                "ip_rules_added": ["198.51.100.0/24"],
                "ip_rules_removed": ["192.0.2.0/24"],
                "ip_rules_modified": [],
            },
        });
        let mut populated_text = String::new();
        render_config_preview(&populated, &mut populated_text);
        assert!(
            populated_text.contains("service_changes (1): filter.ipv6\n"),
            "{populated_text}"
        );
        assert!(
            populated_text.contains("strategies_added (1): tls_multidisorder\n"),
            "{populated_text}"
        );
        assert!(
            populated_text.contains("domains_added (1): youtube.com\n"),
            "{populated_text}"
        );
        assert!(
            populated_text.contains("ip_rules_removed (1): 192.0.2.0/24\n"),
            "{populated_text}"
        );
        assert!(
            !populated_text.contains("diff: no semantic changes"),
            "{populated_text}"
        );
        assert!(
            populated_text.contains("note: applying this config invalidates learned state\n"),
            "{populated_text}"
        );
    }
}
