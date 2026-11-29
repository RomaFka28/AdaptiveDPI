//! CLI parser, IPC mapping and safe lifecycle plans.

pub mod update;

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use adpi_config::{validate_bundle, ConfigBundle, ConfigError};
use adpi_ipc::{
    decode_frame, encode_frame, Command, ConfigCommand, DomainCommand, IpcTransport, ProtocolError,
    RecvFrame, Request, Response, MAX_LOG_TAIL_LINES, PROTOCOL_VERSION,
};
use adpi_model::DomainName;
use adpi_win::doctor::SystemProbes;

const REQUEST_ID: u64 = 1;
const IPC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_POLL_INTERVAL: Duration = Duration::from_millis(1);

pub mod doctor;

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
    if local && !matches!(command, CliCommand::Doctor) {
        return Err(CliError::Usage(
            "--local is only valid for the doctor command".to_owned(),
        ));
    }
    Ok(Cli {
        command,
        json,
        local,
    })
}

fn validate_exact_domain(value: &str) -> Result<String, CliError> {
    DomainName::parse(value)
        .map(|domain| domain.as_str().to_owned())
        .map_err(|error| CliError::Usage(format!("invalid domain: {error}")))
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

fn error_output(json: bool, message: String) -> String {
    if json {
        serde_json::json!({"status": "error", "message": message}).to_string()
    } else {
        message
    }
}

/// Возвращает справку с реализованными и явно помеченными отложенными командами.
#[must_use]
pub fn render_help() -> String {
    "AdaptiveDPI commands (exit codes: 0 ok, 1 runtime, 2 usage):
  --json
  status
  doctor
  doctor --local  (local probes cannot verify fail-open; a healthy verdict needs adapter evidence)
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

Not implemented:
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
            CliCommand::ConfigValidate(_) | CliCommand::ConfigApply(_) | CliCommand::Help => {
                return Err(CliError::Usage(
                    "command requires local validation or has no IPC request".to_owned(),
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
    if cli.local {
        // Локальный режим не должен молча уходить в IPC: либо doctor без
        // транспорта, либо явный usage error.
        return match &cli.command {
            CliCommand::Doctor => match doctor::run(&SystemProbes::discover(), cli.json) {
                Ok(result) => result,
                Err(error) => (ExitCode::Runtime, format!("doctor report failed: {error}")),
            },
            _ => (
                ExitCode::Usage,
                "--local is only valid for the doctor command".to_owned(),
            ),
        };
    }

    match &cli.command {
        CliCommand::Help => return (ExitCode::Ok, render_help()),
        CliCommand::Install => {
            let message = ServiceInstallPlan.render();
            return (
                ExitCode::Runtime,
                error_output(cli.json, message.to_owned()),
            );
        }
        CliCommand::Uninstall => {
            let message = ServiceUninstallPlan.render();
            return (
                ExitCode::Runtime,
                error_output(cli.json, message.to_owned()),
            );
        }
        CliCommand::Update { .. } => {
            return (
                ExitCode::Runtime,
                error_output(
                    cli.json,
                    "update needs a pinned release transport and verifier; this build does not ship either"
                        .to_owned(),
                ),
            )
        }
        CliCommand::ConfigValidate(path) | CliCommand::ConfigApply(path) => {
            let canonical = match canonical_config_path(path) {
                Ok(path) => path,
                Err(error) => return (ExitCode::Usage, error_output(cli.json, error.to_string())),
            };
            if let Err(error) = validate_local_config(&canonical) {
                return (ExitCode::Usage, error_output(cli.json, error.to_string()));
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
            let path = match wire_path(&canonical) {
                Ok(path) => path,
                Err(error) => return (ExitCode::Usage, error_output(cli.json, error.to_string())),
            };
            let request = Request {
                version: PROTOCOL_VERSION,
                request_id: REQUEST_ID,
                command: Command::Config(ConfigCommand::Apply(path)),
            };
            return execute_request(request, transport, cli.json);
        }
        _ => {}
    }

    let request = match cli.to_request() {
        Ok(request) => request,
        Err(error) => return (ExitCode::Usage, error_output(cli.json, error.to_string())),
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
    let doctor_request = matches!(&request.command, Command::Doctor);
    let request_json = match request.to_json() {
        Ok(json) => json,
        Err(error) => return (ExitCode::Usage, error_output(json, error.to_string())),
    };
    let frame = match encode_frame(request_json.as_bytes()) {
        Ok(frame) => frame,
        Err(error) => return (ExitCode::Usage, error_output(json, error.to_string())),
    };
    if let Err(error) = transport.send_frame(&frame) {
        return (ExitCode::Runtime, error_output(json, error.to_string()));
    }

    let deadline = Instant::now() + IPC_RESPONSE_TIMEOUT;
    let response = loop {
        match transport.recv_frame() {
            Ok(RecvFrame::Frame(frame)) => {
                let payload = match decode_frame(&frame) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return (ExitCode::Runtime, error_output(json, error.to_string()))
                    }
                };
                let json_text = match std::str::from_utf8(payload) {
                    Ok(json) => json,
                    Err(error) => {
                        return (ExitCode::Runtime, error_output(json, error.to_string()))
                    }
                };
                let response = match Response::from_json(json_text) {
                    Ok(response) => response,
                    Err(error) => {
                        return (ExitCode::Runtime, error_output(json, error.to_string()))
                    }
                };
                match response.expect_for(request.request_id) {
                    Ok(response) => break response,
                    Err(error) => {
                        return (ExitCode::Runtime, error_output(json, error.to_string()))
                    }
                }
            }
            Ok(RecvFrame::WouldBlock) => {
                if Instant::now() >= deadline {
                    return (
                        ExitCode::Runtime,
                        error_output(json, "timed out waiting for service response".to_owned()),
                    );
                }
                std::thread::sleep(IPC_POLL_INTERVAL);
            }
            Ok(RecvFrame::Closed) => {
                return (
                    ExitCode::Runtime,
                    error_output(json, "IPC transport is closed".to_owned()),
                )
            }
            Err(error) => return (ExitCode::Runtime, error_output(json, error.to_string())),
        }
    };
    match response.result {
        Ok(value) => {
            if doctor_request {
                // Ответ службы — тот же DoctorReport, поэтому вердикт, exit
                // code и текст считаются общим кодом, а не печатью сырого JSON.
                return match doctor::run_ipc(value, json) {
                    Ok(result) => result,
                    Err(error) => (
                        ExitCode::Runtime,
                        error_output(
                            json,
                            format!("doctor response does not match DoctorReport: {error}"),
                        ),
                    ),
                };
            }
            let output = if json {
                serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned())
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| "ok".to_owned())
            };
            (ExitCode::Ok, output)
        }
        Err(error) => (ExitCode::Runtime, error_output(json, error.message)),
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

    /// Человекочитаемое описание безопасного плана.
    #[must_use]
    pub const fn render(&self) -> &'static str {
        "install execution not implemented; plan: AdaptiveDPI, demand start, WinDivert unchanged"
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

    /// Человекочитаемое описание безопасного плана.
    #[must_use]
    pub const fn render(&self) -> &'static str {
        "uninstall execution not implemented; plan: AdaptiveDPI only; WinDivert/zapret/routes/DNS unchanged"
    }
}
