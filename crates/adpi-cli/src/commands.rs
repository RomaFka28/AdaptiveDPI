//! CLI parser, IPC mapping and safe lifecycle plans.

use std::fmt;
use std::path::Path;

use adpi_config::{validate_bundle, ConfigBundle, ConfigError};
use adpi_ipc::{
    decode_frame, encode_frame, Command, ConfigCommand, DomainCommand, IpcTransport, ProtocolError,
    RecvFrame, Request, Response, PROTOCOL_VERSION,
};

/// Код выхода CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    /// Команда выполнена.
    Ok = 0,
    /// Ошибка сервиса/транспорта/конфигурации во время выполнения.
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
    /// Запрошена справка.
    Help,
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
            Self::Help => f.write_str("help requested"),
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
            Self::Usage(_) | Self::Help => None,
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
    let json = args.iter().any(|arg| arg == "--json");
    args.retain(|arg| arg != "--json");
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
            CliCommand::DomainsAdd(rest[1].clone())
        }
        "domains" if rest.first().map(String::as_str) == Some("remove") && rest.len() == 2 => {
            CliCommand::DomainsRemove(rest[1].clone())
        }
        "pause" if rest.is_empty() => CliCommand::Pause,
        "resume" if rest.is_empty() => CliCommand::Resume,
        "probe" if rest.len() == 1 => CliCommand::Probe(rest[0].clone()),
        "log-tail" if rest.len() <= 1 => {
            let lines = match rest.first() {
                Some(value) => value
                    .parse::<u32>()
                    .map_err(|_| CliError::Usage("invalid log-tail line count".to_owned()))?,
                None => 100,
            };
            CliCommand::LogTail(lines)
        }
        "shutdown" if rest.is_empty() => CliCommand::Shutdown,
        "install" if rest.is_empty() => CliCommand::Install,
        "uninstall" if rest.is_empty() => CliCommand::Uninstall,
        _ => {
            return Err(CliError::Usage(format!(
                "unknown or malformed command: {name}"
            )))
        }
    };
    Ok(Cli { command, json })
}

/// Возвращает справку только по реализованным командам.
#[must_use]
pub fn render_help() -> String {
    "AdaptiveDPI commands:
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
"
    .to_owned()
}

impl Cli {
    /// Преобразует команду в IPC Request.
    pub fn to_request(&self) -> Result<Request, CliError> {
        let command = match &self.command {
            CliCommand::Status => Command::Status,
            CliCommand::Doctor => Command::Doctor,
            CliCommand::ConfigValidate(_) | CliCommand::ConfigApply(_) => {
                return Err(CliError::Usage(
                    "config commands are executed locally before IPC".to_owned(),
                ))
            }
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
            CliCommand::Install | CliCommand::Uninstall | CliCommand::Help => {
                return Err(CliError::Usage("command has no IPC request".to_owned()))
            }
        };
        Ok(Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            command,
        })
    }
}

/// Выполняет CLI-команду через переданный транспорт.
pub fn run_with_transport(cli: &Cli, transport: &mut dyn IpcTransport) -> ExitCode {
    match &cli.command {
        CliCommand::Help => return ExitCode::Usage,
        CliCommand::Install | CliCommand::Uninstall => return ExitCode::Usage,
        CliCommand::ConfigValidate(path) | CliCommand::ConfigApply(path) => {
            if validate_local_config(Path::new(path)).is_err() {
                return ExitCode::Usage;
            }
            if matches!(cli.command, CliCommand::ConfigValidate(_)) {
                return ExitCode::Ok;
            }
        }
        _ => {}
    }

    let request = match cli.to_request() {
        Ok(request) => request,
        Err(_) => return ExitCode::Usage,
    };
    if matches!(cli.command, CliCommand::ConfigApply(_)) {
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            command: Command::Config(ConfigCommand::Apply),
        };
        return execute_request(request, transport);
    }
    execute_request(request, transport)
}

fn validate_local_config(path: &Path) -> Result<(), ConfigError> {
    let bundle = ConfigBundle::load(path)?;
    validate_bundle(&bundle).map_err(ConfigError::Validation)?;
    Ok(())
}

fn execute_request(request: Request, transport: &mut dyn IpcTransport) -> ExitCode {
    let json = match request.to_json() {
        Ok(json) => json,
        Err(_) => return ExitCode::Usage,
    };
    let frame = match encode_frame(json.as_bytes()) {
        Ok(frame) => frame,
        Err(_) => return ExitCode::Usage,
    };
    if transport.send_frame(&frame).is_err() {
        return ExitCode::Runtime;
    }
    let response = match transport.recv_frame() {
        Ok(RecvFrame::Frame(frame)) => match decode_frame(&frame) {
            Ok(payload) => match std::str::from_utf8(payload) {
                Ok(json) => match Response::from_json(json) {
                    Ok(response) => match response.expect_for(request.request_id) {
                        Ok(response) => response,
                        Err(_) => return ExitCode::Runtime,
                    },
                    Err(_) => return ExitCode::Runtime,
                },
                Err(_) => return ExitCode::Runtime,
            },
            Err(_) => return ExitCode::Runtime,
        },
        Ok(RecvFrame::WouldBlock | RecvFrame::Closed) | Err(_) => return ExitCode::Runtime,
    };
    if response.result.is_ok() {
        ExitCode::Ok
    } else {
        ExitCode::Runtime
    }
}

/// Безопасный план установки только службы AdaptiveDPI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInstallPlan {
    /// Имя службы.
    pub service_name: &'static str,
    /// Demand start, без autostart.
    pub demand_start: bool,
    /// Установщик не трогает WinDivert.
    pub install_windivert: bool,
}

impl Default for ServiceInstallPlan {
    fn default() -> Self {
        Self {
            service_name: "AdaptiveDPI",
            demand_start: true,
            install_windivert: false,
        }
    }
}

/// Безопасный план удаления только AdaptiveDPI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceUninstallPlan {
    /// Не удалять чужой WinDivert.
    pub remove_windivert: bool,
    /// Не удалять zapret/winws.
    pub remove_zapret: bool,
    /// Не менять маршруты.
    pub remove_routes: bool,
    /// Не менять DNS.
    pub remove_dns: bool,
}
