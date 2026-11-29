//! CLI parser, IPC mapping and safe lifecycle plans.

pub mod update;

use std::fmt;
use std::path::Path;

use adpi_config::{validate_bundle, ConfigBundle, ConfigError};
use adpi_ipc::{
    decode_frame, encode_frame, Command, ConfigCommand, DomainCommand, IpcTransport, ProtocolError,
    RecvFrame, Request, Response, MAX_LOG_TAIL_LINES, PROTOCOL_VERSION,
};
use adpi_model::DomainName;

const REQUEST_ID: u64 = 1;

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

/// Команда CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    /// Показать справку.
    Help,
    /// Статус сервиса.
    Status,
    /// Диагностика.
    Doctor,
    /// Локально проверить конфигурацию.
    ConfigValidate(String),
    /// Применить конфигурацию через сервис.
    ConfigApply(String),
    /// Показать домены.
    DomainsList,
    /// Добавить домен.
    DomainsAdd(String),
    /// Удалить домен.
    DomainsRemove(String),
    /// Maintenance direct mode.
    Pause,
    /// Выйти из maintenance direct mode.
    Resume,
    /// Проверить стратегию домена.
    Probe(String),
    /// Последние строки лога.
    LogTail(u32),
    /// Terminal shutdown.
    Shutdown,
    /// План установки службы.
    Install,
    /// План удаления службы.
    Uninstall,
    /// Проверить и установить обновление из GitHub Releases.
    Update {
        /// Только проверить релиз, ничего не устанавливать.
        check: bool,
    },
}

/// Разобранная команда CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cli {
    /// Команда.
    pub command: CliCommand,
    /// Нужен JSON output.
    pub json: bool,
}

/// Разбирает аргументы без внешних CLI-зависимостей.
pub fn parse<I, S>(args: I) -> Result<Cli, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_owned())
        .skip(1)
        .collect();
    let mut json = false;
    if args.first().map(String::as_str) == Some("--json") {
        json = true;
        args.remove(0);
    } else if args.last().map(String::as_str) == Some("--json") {
        json = true;
        args.pop();
    }
    let Some((name, rest)) = args.split_first() else {
        return Err(CliError::Usage("missing command".to_owned()));
    };
    let command = match name.as_str() {
        "--help" | "-h" | "help" => CliCommand::Help,
        "status" if rest.is_empty() => CliCommand::Status,
        "doctor" if rest.is_empty() => CliCommand::Doctor,
        "config" if rest.first().map(String::as_str) == Some("validate") && rest.len() == 2 => {
            CliCommand::ConfigValidate(rest[1].clone())
        }
        "config" if rest.first().map(String::as_str) == Some("apply") && rest.len() == 2 => {
            CliCommand::ConfigApply(rest[1].clone())
        }
        "domains" if rest.first().map(String::as_str) == Some("list") && rest.len() == 1 => {
            CliCommand::DomainsList
        }
        "domains" if rest.first().map(String::as_str) == Some("add") && rest.len() == 2 => {
            CliCommand::DomainsAdd(validate_domain(&rest[1])?)
        }
        "domains" if rest.first().map(String::as_str) == Some("remove") && rest.len() == 2 => {
            CliCommand::DomainsRemove(validate_domain(&rest[1])?)
        }
        "pause" if rest.is_empty() => CliCommand::Pause,
        "resume" if rest.is_empty() => CliCommand::Resume,
        "probe" if rest.len() == 1 => CliCommand::Probe(validate_domain(&rest[0])?),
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
        "install" if rest.is_empty() => CliCommand::Install,
        "uninstall" if rest.is_empty() => CliCommand::Uninstall,
        "update" if rest.is_empty() => CliCommand::Update { check: false },
        "update" if rest.len() == 1 && rest[0] == "--check" => CliCommand::Update { check: true },
        _ => {
            return Err(CliError::Usage(format!(
                "unknown or malformed command: {name}"
            )))
        }
    };
    Ok(Cli { command, json })
}

fn validate_domain(value: &str) -> Result<String, CliError> {
    let normalized = if let Some(suffix) = value.strip_prefix("*.") {
        let suffix = DomainName::parse(suffix)
            .map_err(|error| CliError::Usage(format!("invalid domain pattern: {error}")))?;
        format!("*.{}", suffix.as_str())
    } else {
        DomainName::parse(value)
            .map_err(|error| CliError::Usage(format!("invalid domain: {error}")))?
            .as_str()
            .to_owned()
    };
    Ok(normalized)
}

/// Возвращает справку только по реализованным командам.
#[must_use]
pub fn render_help() -> String {
    "AdaptiveDPI commands (exit codes: 0 ok, 1 runtime, 2 usage):
  --json
  status
  doctor
  config validate <dir>
  config apply <dir>
  domains list
  domains add <domain>
  domains remove <domain>
  pause
  resume
  probe <domain>
  log-tail [lines]
  shutdown
  install
  uninstall
  update [--check]
"
    .to_owned()
}

impl Cli {
    /// Преобразует команду в IPC Request.
    pub fn to_request(&self) -> Result<Request, CliError> {
        let command = match &self.command {
            CliCommand::Status => Command::Status,
            CliCommand::Doctor => Command::Doctor,
            CliCommand::ConfigValidate(_) | CliCommand::Help => {
                return Err(CliError::Usage("command has no IPC request".to_owned()))
            }
            CliCommand::ConfigApply(path) => Command::Config(ConfigCommand::Apply(path.clone())),
            CliCommand::DomainsList => Command::Domains(DomainCommand::List),
            CliCommand::DomainsAdd(domain) => Command::Domains(DomainCommand::Add(domain.clone())),
            CliCommand::DomainsRemove(domain) => {
                Command::Domains(DomainCommand::Remove(domain.clone()))
            }
            CliCommand::Pause => Command::Pause,
            CliCommand::Resume => Command::Resume,
            CliCommand::Probe(domain) => Command::Probe(domain.clone()),
            CliCommand::LogTail(lines) => Command::LogTail { lines: *lines },
            CliCommand::Shutdown => Command::Shutdown,
            CliCommand::Install | CliCommand::Uninstall | CliCommand::Update { .. } => {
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
    run_with_output(cli, transport).0
}

/// Выполняет команду и возвращает код с текстовым/JSON output.
pub fn run_with_output(cli: &Cli, transport: &mut dyn IpcTransport) -> (ExitCode, String) {
    match &cli.command {
        CliCommand::Help => return (ExitCode::Ok, render_help()),
        CliCommand::Install => {
            return (
                ExitCode::Runtime,
                "install execution not implemented; plan: AdaptiveDPI, demand start, WinDivert unchanged".to_owned(),
            )
        }
        CliCommand::Uninstall => {
            return (
                ExitCode::Runtime,
                "uninstall execution not implemented; plan: AdaptiveDPI only; WinDivert/zapret/routes/DNS unchanged".to_owned(),
            )
        }
        CliCommand::Update { .. } => {
            return (
                ExitCode::Runtime,
                "update needs a pinned release transport and verifier; this build does not ship either"
                    .to_owned(),
            )
        }
        CliCommand::ConfigValidate(path) | CliCommand::ConfigApply(path) => {
            let canonical = match std::fs::canonicalize(path) {
                Ok(path) => path,
                Err(error) => return (ExitCode::Usage, error.to_string()),
            };
            if let Err(error) = validate_local_config(&canonical) {
                return (ExitCode::Usage, error.to_string());
            }
            if matches!(cli.command, CliCommand::ConfigValidate(_)) {
                let output = if cli.json {
                    serde_json::to_string(&serde_json::json!({"status":"valid"}))
                        .unwrap_or_else(|_| "{}".to_owned())
                } else {
                    "configuration valid".to_owned()
                };
                return (ExitCode::Ok, output);
            }
            let request = Request {
                version: PROTOCOL_VERSION,
                request_id: REQUEST_ID,
                command: Command::Config(ConfigCommand::Apply(
                    canonical.to_string_lossy().into_owned(),
                )),
            };
            return execute_request(request, transport, cli.json);
        }
        _ => {}
    }

    let request = match cli.to_request() {
        Ok(request) => request,
        Err(error) => return (ExitCode::Usage, error.to_string()),
    };
    execute_request(request, transport, cli.json)
}

fn validate_local_config(path: &Path) -> Result<(), ConfigError> {
    let bundle = ConfigBundle::load(path)?;
    validate_bundle(&bundle).map_err(ConfigError::Validation)?;
    Ok(())
}

fn execute_request(
    request: Request,
    transport: &mut dyn IpcTransport,
    json: bool,
) -> (ExitCode, String) {
    let request_json = match request.to_json() {
        Ok(json) => json,
        Err(error) => return (ExitCode::Usage, error.to_string()),
    };
    let frame = match encode_frame(request_json.as_bytes()) {
        Ok(frame) => frame,
        Err(error) => return (ExitCode::Usage, error.to_string()),
    };
    if let Err(error) = transport.send_frame(&frame) {
        return (ExitCode::Runtime, error.to_string());
    }
    let response = match transport.recv_frame() {
        Ok(RecvFrame::Frame(frame)) => match decode_frame(&frame) {
            Ok(payload) => match std::str::from_utf8(payload) {
                Ok(json) => match Response::from_json(json) {
                    Ok(response) => match response.expect_for(request.request_id) {
                        Ok(response) => response,
                        Err(error) => return (ExitCode::Runtime, error.to_string()),
                    },
                    Err(error) => return (ExitCode::Runtime, error.to_string()),
                },
                Err(error) => return (ExitCode::Runtime, error.to_string()),
            },
            Err(error) => return (ExitCode::Runtime, error.to_string()),
        },
        Ok(RecvFrame::WouldBlock) => {
            return (ExitCode::Runtime, "service did not respond".to_owned())
        }
        Ok(RecvFrame::Closed) => return (ExitCode::Runtime, "IPC transport is closed".to_owned()),
        Err(error) => return (ExitCode::Runtime, error.to_string()),
    };
    match response.result {
        Ok(value) => {
            let output = if json {
                serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned())
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| "ok".to_owned())
            };
            (ExitCode::Ok, output)
        }
        Err(error) => (ExitCode::Runtime, error.message),
    }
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

    /// Установщик не трогает WinDivert.
    #[must_use]
    pub const fn installs_windivert(&self) -> bool {
        false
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

    /// Не удалять чужой WinDivert.
    #[must_use]
    pub const fn removes_windivert(&self) -> bool {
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
}
