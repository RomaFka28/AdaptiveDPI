//! Safe IPC protocol client and fixed-argument `adpi-cli` runner.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use adpi_ipc::proto::{Command, DomainCommand, Request, Response, PROTOCOL_VERSION};
use adpi_ipc::{decode_frame, encode_frame, IpcTransport, ProtocolError, RecvFrame};

const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(3);

/// Error produced when talking to `adpi-ipc` or `adpi-cli`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcClientError {
    /// Service IPC endpoint could not be reached or closed unexpectedly.
    Unavailable(String),
    /// Wire framing or JSON protocol error.
    Protocol(String),
    /// Service returned a structured error payload (`ok: false`).
    ServiceError {
        /// Stable error code from the service.
        code: String,
        /// Human-readable message without secrets.
        message: String,
    },
    /// Request/response correlation ID did not match.
    RequestIdMismatch {
        /// Expected request ID.
        expected: u64,
        /// Returned request ID.
        actual: u64,
    },
}

impl fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "IPC unavailable: {msg}"),
            Self::Protocol(msg) => write!(f, "IPC protocol error: {msg}"),
            Self::ServiceError { code, message } => write!(f, "service error [{code}]: {message}"),
            Self::RequestIdMismatch { expected, actual } => {
                write!(
                    f,
                    "IPC request_id mismatch: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for IpcClientError {}

impl From<ProtocolError> for IpcClientError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err.to_string())
    }
}

/// Abstract IPC client used by the GUI logic layer.
pub trait IpcClient {
    /// Sends one typed `adpi-ipc` command and returns the correlated response.
    fn request(&mut self, command: Command) -> Result<Response, IpcClientError>;
}

/// Concrete `IpcClient` layered directly on top of `adpi_ipc::IpcTransport`.
pub struct TransportIpcClient<T> {
    transport: T,
    next_request_id: u64,
    timeout: Duration,
}

impl<T: IpcTransport> TransportIpcClient<T> {
    /// Wraps an `IpcTransport` with default timeout and monotonic request IDs starting at 1.
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            next_request_id: 1,
            timeout: DEFAULT_IPC_TIMEOUT,
        }
    }

    /// Sets the per-request receive timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns a mutable reference to the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

impl<T: IpcTransport> IpcClient for TransportIpcClient<T> {
    fn request(&mut self, command: Command) -> Result<Response, IpcClientError> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);

        let request = Request {
            version: PROTOCOL_VERSION,
            request_id,
            command,
        };
        let payload = request.to_json()?;
        let frame = encode_frame(payload.as_bytes())?;

        self.transport
            .send_frame(&frame)
            .map_err(|err| IpcClientError::Unavailable(err.to_string()))?;

        let deadline = Instant::now() + self.timeout;
        let raw = match self
            .transport
            .recv_frame_until(deadline)
            .map_err(|err| IpcClientError::Unavailable(err.to_string()))?
        {
            RecvFrame::Frame(bytes) => bytes,
            RecvFrame::WouldBlock => {
                return Err(IpcClientError::Unavailable("request timed out".to_owned()));
            }
            RecvFrame::Closed => {
                return Err(IpcClientError::Unavailable(
                    "pipe closed by service".to_owned(),
                ));
            }
        };

        let decoded = decode_frame(&raw)?;
        let json = std::str::from_utf8(decoded)
            .map_err(|err| IpcClientError::Protocol(format!("invalid UTF-8 response: {err}")))?;
        let response = Response::from_json(json)?;

        if response.request_id != request_id {
            return Err(IpcClientError::RequestIdMismatch {
                expected: request_id,
                actual: response.request_id,
            });
        }

        if let Err(err) = &response.result {
            return Err(IpcClientError::ServiceError {
                code: err.code.clone(),
                message: err.message.clone(),
            });
        }

        Ok(response)
    }
}

/// Fetches service status over `IpcClient`.
pub fn fetch_status(client: &mut dyn IpcClient) -> Result<Response, IpcClientError> {
    client.request(Command::Status)
}

/// Fetches the first page of domain selection entries over `IpcClient`.
pub fn fetch_selection(
    client: &mut dyn IpcClient,
    offset: u32,
    limit: u32,
) -> Result<Response, IpcClientError> {
    client.request(Command::Domains(DomainCommand::ListSelection {
        offset,
        limit,
    }))
}

/// Sends `Command::Pause` over `IpcClient`.
pub fn send_pause(client: &mut dyn IpcClient) -> Result<Response, IpcClientError> {
    client.request(Command::Pause)
}

/// Sends `Command::Resume` over `IpcClient`.
pub fn send_resume(client: &mut dyn IpcClient) -> Result<Response, IpcClientError> {
    client.request(Command::Resume)
}

/// Sends `Command::Doctor` over `IpcClient`.
pub fn send_doctor(client: &mut dyn IpcClient) -> Result<Response, IpcClientError> {
    client.request(Command::Doctor)
}

/// Result of a single silent background poll over direct IPC (no `adpi-cli` spawn).
#[derive(Debug)]
pub struct DirectPollResult {
    /// Parsed JSON payload from `Command::Status`.
    pub status: Result<serde_json::Value, String>,
    /// Optional parsed JSON payload from `DomainCommand::ListSelection`.
    pub selection: Option<serde_json::Value>,
}

/// Fetches `Status` and (when healthy) the first page of `ListSelection` over an `IpcClient`.
pub fn poll_status_and_selection(client: &mut dyn IpcClient) -> DirectPollResult {
    let status = match fetch_status(client) {
        Ok(response) => response
            .result
            .map_err(|err| format!("service error [{}]: {}", err.code, err.message)),
        Err(err) => Err(err.to_string()),
    };
    let selection = if status.is_ok() {
        fetch_selection(client, 0, adpi_ipc::proto::MAX_SELECTION_PAGE)
            .ok()
            .and_then(|response| response.result.ok())
    } else {
        None
    };
    DirectPollResult { status, selection }
}

/// Source for silent background `Status` + `ListSelection` polling.
pub trait DirectIpcPoller: Send + Sync {
    /// Runs one blocking IPC poll on a worker thread.
    fn poll(&self) -> DirectPollResult;
}

/// Windows named-pipe transport backed by `adpi_win::WindowsPipeClient`.
///
/// Uses lazy connection and pins the server process to the SCM-recorded image
/// path in session 0 (same security check as `adpi-cli`).
#[cfg(windows)]
pub struct WindowsDirectPipeTransport {
    client: Option<adpi_win::WindowsPipeClient>,
    closed: bool,
}

#[cfg(windows)]
impl Default for WindowsDirectPipeTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl WindowsDirectPipeTransport {
    /// Creates an unconnected direct pipe transport.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            client: None,
            closed: false,
        }
    }

    fn client(&mut self) -> Result<&mut adpi_win::WindowsPipeClient, ProtocolError> {
        if self.closed {
            return Err(ProtocolError::Closed);
        }
        if self.client.is_none() {
            let sid = adpi_win::ipc_server::current_user_sid().map_err(|err| {
                ProtocolError::Transport {
                    class: "owner",
                    message: err.to_string(),
                }
            })?;
            let client = adpi_win::WindowsPipeClient::connect(&sid).map_err(|err| {
                if err.is_missing_pipe() {
                    ProtocolError::Closed
                } else {
                    ProtocolError::Transport {
                        class: "win32",
                        message: err.to_string(),
                    }
                }
            })?;
            let image = adpi_win::service_manager_windows::service_image_path().map_err(|err| {
                ProtocolError::Transport {
                    class: "server",
                    message: format!("cannot read the service image path: {err}"),
                }
            })?;
            client
                .verify_server_process(&image, true)
                .map_err(|err| ProtocolError::Transport {
                    class: "server",
                    message: err.to_string(),
                })?;
            self.client = Some(client);
        }
        self.client.as_mut().ok_or(ProtocolError::Closed)
    }
}

#[cfg(windows)]
impl IpcTransport for WindowsDirectPipeTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        self.client()?
            .send_frame(frame)
            .map_err(|err| ProtocolError::Transport {
                class: "win32",
                message: err.to_string(),
            })
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        self.client()?
            .recv_frame()
            .map_err(|err| ProtocolError::Transport {
                class: "win32",
                message: err.to_string(),
            })
    }

    fn recv_frame_until(&mut self, deadline: Instant) -> Result<RecvFrame, ProtocolError> {
        let client = self.client()?;
        match client.recv_frame_until(deadline) {
            Ok(frame) => Ok(frame),
            Err(adpi_win::IpcServerError::Timeout { .. }) => Ok(RecvFrame::WouldBlock),
            Err(err) => Err(ProtocolError::Transport {
                class: "win32",
                message: err.to_string(),
            }),
        }
    }

    fn close(&mut self) {
        self.closed = true;
        if let Some(mut client) = self.client.take() {
            client.close();
        }
    }
}

/// Production direct-IPC poller connecting straight to the service named pipe.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsDirectPipePoller;

#[cfg(windows)]
impl DirectIpcPoller for WindowsDirectPipePoller {
    fn poll(&self) -> DirectPollResult {
        let mut client = TransportIpcClient::new(WindowsDirectPipeTransport::new())
            .with_timeout(Duration::from_secs(2));
        poll_status_and_selection(&mut client)
    }
}

/// Target service selector for `adpi-cli calibrate --service <target>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CalibrateTarget {
    /// All supported services (`youtube`, `discord`, `roblox`, `x`).
    All,
    /// YouTube only (faster default).
    #[default]
    YouTube,
    /// Discord only (faster).
    Discord,
    /// Roblox only (faster).
    Roblox,
    /// X/Twitter only (faster).
    X,
}

impl CalibrateTarget {
    /// All selectable targets in UI order.
    pub const ALL: [Self; 5] = [
        Self::YouTube,
        Self::Discord,
        Self::Roblox,
        Self::X,
        Self::All,
    ];

    /// Returns the fixed `--service` CLI value.
    #[must_use]
    pub const fn as_cli_value(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::YouTube => "youtube",
            Self::Discord => "discord",
            Self::Roblox => "roblox",
            Self::X => "x",
        }
    }

    /// Returns the UI label shown in the dropdown.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "Все сервисы",
            Self::YouTube => "YouTube",
            Self::Discord => "Discord",
            Self::Roblox => "Roblox",
            Self::X => "X",
        }
    }
}

/// Fixed, non-shell actions executed through `adpi-cli` (no arbitrary arguments).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliAction {
    /// Query current service status (`status --json`).
    Status,
    /// Query domain selection entries (`domains list --selection --json`).
    ListSelection,
    /// Start the installed AdaptiveDPI Windows service (`start --json`).
    StartService,
    /// Stop the installed AdaptiveDPI Windows service (`stop --json`).
    StopService,
    /// Pause DPI processing (`pause --json`).
    Pause,
    /// Resume DPI processing (`resume --json`).
    Resume,
    /// Query Windows SCM autostart status (`autostart status --json`).
    AutostartStatus,
    /// Enable Windows SCM delayed autostart (`autostart enable --json`).
    AutostartEnable,
    /// Disable Windows SCM autostart (`autostart disable --json`).
    AutostartDisable,
    /// Enable the `[voice]` UDP contour (`voice enable --json`).
    VoiceEnable,
    /// Disable the `[voice]` UDP contour (`voice disable --json`).
    VoiceDisable,
    /// Check Clash Verge status (`clash status --json`).
    ClashStatus,
    /// Patch Clash Verge profile with DIRECT rules (`clash patch`).
    ClashSetup,
    /// Restore Clash Verge profile from AdaptiveDPI backup (`clash restore`).
    ClashRestore,
    /// Restore Clash Verge profile strictly from `.adpi-backup` (`clash restore --from-backup`).
    ClashRestoreFromBackup,
    /// Run read-only DPI diagnostic suite (`diagnose --suite --json`).
    Diagnose,
    /// Run non-destructive calibration dry-run (`calibrate --service all --json`).
    Calibrate,
    /// Apply calibrated strategies (`calibrate --service <target> --apply --json`).
    CalibrateApply,
    /// Add a custom domain (`domains add <domain>`).
    DomainsAdd,
    /// Remove a custom domain (`domains remove <domain>`).
    DomainsRemove,
    /// Collect redacted doctor output for an issue (`doctor --issue`).
    DoctorIssue,
    /// Check whether a newer AdaptiveDPI release is available (`update --check --json`).
    UpdateCheck,
    /// Download and install a verified AdaptiveDPI service update (`update --json`).
    UpdateApply,
    /// Download and verify the full-app installer (`update --setup --json`).
    UpdateSetup,
}

impl CliAction {
    /// Returns the fixed argv slice passed directly to `adpi-cli`.
    #[must_use]
    pub const fn args(self) -> &'static [&'static str] {
        match self {
            Self::Status => &["status", "--json"],
            Self::ListSelection => &["domains", "list", "--selection", "--json"],
            Self::StartService => &["start", "--json"],
            Self::StopService => &["stop", "--json"],
            Self::Pause => &["pause", "--json"],
            Self::Resume => &["resume", "--json"],
            Self::AutostartStatus => &["autostart", "status", "--json"],
            Self::AutostartEnable => &["autostart", "enable", "--json"],
            Self::AutostartDisable => &["autostart", "disable", "--json"],
            Self::VoiceEnable => &["voice", "enable", "--json"],
            Self::VoiceDisable => &["voice", "disable", "--json"],
            Self::ClashStatus => &["clash", "status", "--json"],
            Self::ClashSetup => &["clash", "patch"],
            Self::ClashRestore => &["clash", "restore"],
            Self::ClashRestoreFromBackup => &["clash", "restore", "--from-backup"],
            Self::Diagnose => &["diagnose", "--suite", "--json"],
            Self::Calibrate => &["calibrate", "--service", "all", "--json"],
            Self::CalibrateApply => &["calibrate", "--service", "all", "--apply", "--json"],
            Self::DomainsAdd => &["domains", "add"],
            Self::DomainsRemove => &["domains", "remove"],
            Self::DoctorIssue => &["doctor", "--issue"],
            Self::UpdateCheck => &["update", "--check", "--json"],
            Self::UpdateApply => &["update", "--json"],
            Self::UpdateSetup => &["update", "--setup", "--json"],
        }
    }

    /// Returns a human-readable label for logs and UI feedback.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Status => "Статус",
            Self::ListSelection => "Выбор стратегий",
            Self::StartService => "Запуск службы",
            Self::StopService => "Остановка службы",
            Self::Pause => "Пауза",
            Self::Resume => "Возобновить",
            Self::AutostartStatus => "Статус автозапуска",
            Self::AutostartEnable => "Включение автозапуска",
            Self::AutostartDisable => "Отключение автозапуска",
            Self::VoiceEnable => "Включение [voice]",
            Self::VoiceDisable => "Отключение [voice]",
            Self::ClashStatus => "Статус Clash Verge",
            Self::ClashSetup => "Настроить с Clash Verge",
            Self::ClashRestore | Self::ClashRestoreFromBackup => "Откатить Clash Verge",
            Self::Diagnose => "Диагностика",
            Self::Calibrate => "Калибровка",
            Self::CalibrateApply => "Применение стратегий",
            Self::DomainsAdd => "Добавление домена",
            Self::DomainsRemove => "Удаление домена",
            Self::DoctorIssue => "Отчёт для Issue",
            Self::UpdateCheck => "Проверка обновлений",
            Self::UpdateApply => "Обновление службы",
            Self::UpdateSetup => "Загрузка обновления",
        }
    }

    /// Returns the fixed `--elevated-action` verb for privileged actions allowed through UAC.
    #[must_use]
    pub const fn elevated_verb(self) -> Option<&'static str> {
        match self {
            Self::StartService => Some("start"),
            Self::StopService => Some("stop"),
            Self::Pause => Some("pause"),
            Self::Resume => Some("resume"),
            Self::AutostartEnable => Some("autostart-enable"),
            Self::AutostartDisable => Some("autostart-disable"),
            Self::VoiceEnable => Some("voice-enable"),
            Self::VoiceDisable => Some("voice-disable"),
            Self::UpdateApply => Some("update"),
            Self::CalibrateApply => Some("calibrate-apply-all"),
            Self::Status
            | Self::ListSelection
            | Self::AutostartStatus
            | Self::ClashStatus
            | Self::ClashSetup
            | Self::ClashRestore
            | Self::ClashRestoreFromBackup
            | Self::Diagnose
            | Self::Calibrate
            | Self::DomainsAdd
            | Self::DomainsRemove
            | Self::DoctorIssue
            | Self::UpdateCheck
            | Self::UpdateSetup => None,
        }
    }

    /// Returns the fixed `--elevated-action` verb for privileged actions, taking the
    /// calibration target into account for [`Self::CalibrateApply`].
    #[must_use]
    pub const fn elevated_verb_with_target(self, target: CalibrateTarget) -> Option<&'static str> {
        if matches!(self, Self::CalibrateApply) {
            return Some(match target {
                CalibrateTarget::All => "calibrate-apply-all",
                CalibrateTarget::YouTube => "calibrate-apply-youtube",
                CalibrateTarget::Discord => "calibrate-apply-discord",
                CalibrateTarget::Roblox => "calibrate-apply-roblox",
                CalibrateTarget::X => "calibrate-apply-x",
            });
        }
        self.elevated_verb()
    }

    /// Parses a fixed `--elevated-action` verb back into its allowlisted `(CliAction, CalibrateTarget)`.
    #[must_use]
    pub fn from_elevated_verb_with_target(verb: &str) -> Option<(Self, CalibrateTarget)> {
        match verb {
            "start" => Some((Self::StartService, CalibrateTarget::All)),
            "stop" => Some((Self::StopService, CalibrateTarget::All)),
            "pause" => Some((Self::Pause, CalibrateTarget::All)),
            "resume" => Some((Self::Resume, CalibrateTarget::All)),
            "autostart-enable" => Some((Self::AutostartEnable, CalibrateTarget::All)),
            "autostart-disable" => Some((Self::AutostartDisable, CalibrateTarget::All)),
            "voice-enable" => Some((Self::VoiceEnable, CalibrateTarget::All)),
            "voice-disable" => Some((Self::VoiceDisable, CalibrateTarget::All)),
            "update" => Some((Self::UpdateApply, CalibrateTarget::All)),
            "calibrate-apply-all" => Some((Self::CalibrateApply, CalibrateTarget::All)),
            "calibrate-apply-youtube" => Some((Self::CalibrateApply, CalibrateTarget::YouTube)),
            "calibrate-apply-discord" => Some((Self::CalibrateApply, CalibrateTarget::Discord)),
            "calibrate-apply-roblox" => Some((Self::CalibrateApply, CalibrateTarget::Roblox)),
            "calibrate-apply-x" => Some((Self::CalibrateApply, CalibrateTarget::X)),
            _ => None,
        }
    }

    /// Parses a fixed `--elevated-action` verb back into its allowlisted `CliAction`.
    #[must_use]
    pub fn from_elevated_verb(verb: &str) -> Option<Self> {
        Self::from_elevated_verb_with_target(verb).map(|(action, _)| action)
    }

    /// Builds argv with optional `--profile <path>` appended for Clash actions.
    #[must_use]
    pub fn args_with_profile(self, profile_path: Option<&str>) -> Vec<String> {
        self.args_with_options(profile_path, CalibrateTarget::All)
    }

    /// Builds argv with optional `--profile <path>` (Clash) and `--service <target>` (Calibrate).
    #[must_use]
    pub fn args_with_options(
        self,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
    ) -> Vec<String> {
        self.args_with_clash_services(profile_path, calibrate_target, None)
    }

    /// Builds argv with optional `--profile <path>`, `--service <target>`, and `--services <csv>` (ClashSetup).
    #[must_use]
    pub fn args_with_clash_services(
        self,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
        clash_services: Option<&str>,
    ) -> Vec<String> {
        if self == Self::Calibrate {
            return vec![
                "calibrate".to_owned(),
                "--service".to_owned(),
                calibrate_target.as_cli_value().to_owned(),
                "--json".to_owned(),
            ];
        }
        if self == Self::CalibrateApply {
            return vec![
                "calibrate".to_owned(),
                "--service".to_owned(),
                calibrate_target.as_cli_value().to_owned(),
                "--apply".to_owned(),
                "--json".to_owned(),
            ];
        }
        let mut args: Vec<String> = self.args().iter().map(|s| (*s).to_owned()).collect();
        if matches!(
            self,
            Self::ClashStatus
                | Self::ClashSetup
                | Self::ClashRestore
                | Self::ClashRestoreFromBackup
        ) {
            if let Some(path) = profile_path.map(str::trim).filter(|p| !p.is_empty()) {
                args.push("--profile".to_owned());
                args.push(path.to_owned());
            }
        }
        if self == Self::ClashSetup {
            if let Some(csv) = clash_services.map(str::trim).filter(|s| !s.is_empty()) {
                args.push("--services".to_owned());
                args.push(csv.to_owned());
            }
        }
        args
    }
}

/// Output captured from one `adpi-cli` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutput {
    /// Whether the process exited with status 0.
    pub success: bool,
    /// Standard output (UTF-8 lossy).
    pub stdout: String,
    /// Standard error (UTF-8 lossy).
    pub stderr: String,
}

/// Returns `true` when CLI output indicates missing administrator privileges.
#[must_use]
pub fn output_requires_admin(output: &CliOutput) -> bool {
    for raw in [&output.stderr, &output.stdout] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(code) = value.get("code").and_then(serde_json::Value::as_str) {
                if matches!(code, "admin_required" | "access_denied") {
                    return true;
                }
                if code == "update_failed" {
                    let message = value
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if message.contains("access is denied")
                        || message.contains("os error 5")
                        || message.contains("win32 error 5")
                    {
                        return true;
                    }
                }
            }
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("administrator rights") || lower.contains("admin_required") {
            return true;
        }
    }
    false
}

/// Parses headless elevated helper CLI arguments (`--elevated-action <verb>`),
/// preserving the allowlisted calibration target when applicable.
pub fn parse_elevated_invocation(
    args: &[String],
) -> Result<Option<(CliAction, CalibrateTarget)>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() == 2 && args[0] == "--elevated-action" {
        return CliAction::from_elevated_verb_with_target(&args[1])
            .map(Some)
            .ok_or_else(|| format!("unsupported elevated action: {}", args[1]));
    }
    Err("unexpected command-line arguments".to_owned())
}

/// Parses headless elevated helper CLI arguments (`--elevated-action <verb>`).
///
/// Returns `Ok(None)` when invoked with no arguments (normal GUI launch).
/// Rejects unknown flags, extra arguments, and non-allowlisted verbs.
pub fn parse_elevated_action_args(args: &[String]) -> Result<Option<CliAction>, String> {
    parse_elevated_invocation(args).map(|opt| opt.map(|(action, _)| action))
}

/// Maps the output of an elevated `adpi-cli` invocation into a compact, deterministic exit code.
///
/// This avoids writing temp files from an elevated helper while preserving actionable status codes
/// for the non-elevated GUI parent process.
#[must_use]
pub fn classify_elevated_helper_exit_code(
    action: CliAction,
    success: bool,
    stdout: &str,
    stderr: &str,
) -> i32 {
    if success {
        if action == CliAction::UpdateApply {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
                let status = value
                    .get("update")
                    .and_then(|u| u.get("status"))
                    .and_then(serde_json::Value::as_str);
                if status == Some("up_to_date") {
                    return 10;
                }
            }
        }
        return 0;
    }

    for raw in [stderr, stdout] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut code = String::new();
        let mut message = String::new();
        let mut update_status = String::new();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
            code = value
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            message = value
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            update_status = value
                .get("update")
                .and_then(|u| u.get("status"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
        }
        let haystack = format!("{code} {message} {}", trimmed.to_ascii_lowercase());

        if update_status == "rolled_back" {
            return 25;
        }
        if update_status == "rollback_failed" {
            return 26;
        }
        if matches!(
            code.as_str(),
            "service_not_installed" | "not_installed" | "not_found"
        ) {
            return 20;
        }
        if matches!(code.as_str(), "admin_required" | "access_denied") {
            return 21;
        }
        if code == "transport_closed" {
            return 22;
        }
        if code.contains("timeout") {
            return 23;
        }
        if matches!(code.as_str(), "invalid_state" | "service_state") {
            return 24;
        }
        if action == CliAction::UpdateApply
            && (haystack.contains("attestation") || haystack.contains("signature"))
        {
            return 27;
        }
        if action == CliAction::UpdateApply
            && (haystack.contains("network")
                || haystack.contains("http")
                || haystack.contains("download")
                || haystack.contains("failed to connect")
                || haystack.contains("connection")
                || haystack.contains("dns"))
        {
            return 28;
        }
        if matches!(code.as_str(), "update_failed" | "update_unavailable") {
            return 29;
        }
    }
    1
}

/// Converts a compact exit code from the elevated helper back into a `CliOutput`.
#[must_use]
pub fn elevated_exit_code_to_output(action: CliAction, code: i32, raw_stderr: &str) -> CliOutput {
    let err_json = |err_code: &str, message: &str| {
        serde_json::json!({
            "code": err_code,
            "message": message,
            "status": "error",
        })
        .to_string()
    };

    match code {
        0 => CliOutput {
            success: true,
            stdout: if action == CliAction::UpdateApply {
                r#"{"status":"ok","elevated":true}"#.to_owned()
            } else {
                r#"{"status":"ok"}"#.to_owned()
            },
            stderr: String::new(),
        },
        10 => CliOutput {
            success: true,
            stdout: r#"{"check_only":false,"update":{"status":"up_to_date"}}"#.to_owned(),
            stderr: String::new(),
        },
        1223 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "uac_cancelled",
                "Запрос прав администратора отменён пользователем",
            ),
        },
        2 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json("invalid_action", "Недопустимая привилегированная команда."),
        },
        3 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "cli_not_found",
                "Не найден безопасный adpi-cli.exe рядом с интерфейсом.",
            ),
        },
        20 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "service_not_installed",
                "Служба AdaptiveDPI не установлена. Запустите установщик AdaptiveDPI-Setup.exe.",
            ),
        },
        21 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "admin_required",
                "Требуются права администратора. Подтвердите запрос UAC и повторите попытку.",
            ),
        },
        22 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "transport_closed",
                "Служба AdaptiveDPI остановлена. Нажмите «Включить службу», чтобы запустить защиту.",
            ),
        },
        23 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "timeout",
                "Служба AdaptiveDPI не ответила вовремя. Повторите попытку.",
            ),
        },
        24 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "invalid_state",
                "Некорректное состояние службы для этой операции.",
            ),
        },
        25 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "rolled_back",
                "Обновление не удалось и было безопасно отменено (выполнен откат).",
            ),
        },
        26 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "rollback_failed",
                "Ошибка обновления и неполный откат — проверьте состояние службы или переустановите AdaptiveDPI-Setup.exe.",
            ),
        },
        27 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "signature_invalid",
                "Проверка цифровой подписи релиза не пройдена.",
            ),
        },
        28 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "network_error",
                "Не удалось загрузить обновление с GitHub (ошибка сети).",
            ),
        },
        29 => CliOutput {
            success: false,
            stdout: String::new(),
            stderr: err_json(
                "update_failed",
                "Ошибка обновления службы. Проверьте журнал или установите новый AdaptiveDPI-Setup.exe.",
            ),
        },
        other => {
            let trimmed = raw_stderr.trim();
            let stderr = if trimmed.is_empty() {
                format!(
                    "не удалось выполнить действие с правами администратора (код выхода: {other})"
                )
            } else {
                trimmed.to_owned()
            };
            CliOutput {
                success: false,
                stdout: String::new(),
                stderr,
            }
        }
    }
}

fn is_valid_install_root_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    !raw.is_empty() && path.is_absolute() && !is_unc_or_nul(&raw)
}

/// Resolves `ADPI_INSTALL_ROOT` for unprivileged `adpi-cli update` actions invoked from the GUI.
#[must_use]
pub fn resolve_install_root_for_cli(
    cli_exe: &Path,
    existing_env: Option<&std::ffi::OsStr>,
    program_files: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(val) = existing_env.filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(val);
        if is_valid_install_root_path(&candidate) {
            return Some(candidate);
        }
    }
    if let Some(service_dir) = cli_exe.parent() {
        let is_service_dir = service_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("service"));
        if is_service_dir {
            if let Some(parent_dir) = service_dir.parent() {
                if is_valid_install_root_path(parent_dir) {
                    return Some(parent_dir.to_path_buf());
                }
            }
        }
    }
    program_files
        .filter(|v| !v.is_empty())
        .map(|pf| PathBuf::from(pf).join("AdaptiveDPI"))
        .filter(|p| is_valid_install_root_path(p))
}

/// Strictly resolves `ADPI_INSTALL_ROOT` for elevated `adpi-cli update` without reading env vars.
#[must_use]
pub fn resolve_elevated_install_root(cli_exe: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let service_dir = cli_exe.parent()?;
    let is_service_dir = service_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("service"));
    if !is_service_dir {
        return None;
    }
    let root = service_dir.parent()?;
    if !is_valid_install_root_path(root) {
        return None;
    }
    if root
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    if !root.is_dir() || has_reparse_point_ancestor(root) {
        return None;
    }
    Some(root.to_path_buf())
}

/// Executes one allowlisted privileged `adpi-cli` action without spawning any console window.
///
/// Resolves `adpi-cli.exe` strictly beside the current executable (never via `PATH`).
#[must_use]
/// Runs one allowlisted elevated action with an optional calibration target and returns a compact exit code.
pub fn run_elevated_helper_with_target(action: CliAction, target: CalibrateTarget) -> i32 {
    if action.elevated_verb_with_target(target).is_none() {
        return 2;
    }
    let exe_name = if cfg!(windows) {
        "adpi-cli.exe"
    } else {
        "adpi-cli"
    };
    let Some(cli_exe) = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|dir| dir.join(exe_name)))
    else {
        return 3;
    };
    if !is_safe_local_file(&cli_exe) {
        return 3;
    }
    let mut cmd = ProcessCommand::new(&cli_exe);
    cmd.args(action.args_with_options(None, target))
        .env_remove("ADPI_INSTALL_ROOT")
        .stdin(Stdio::null());
    if action == CliAction::UpdateApply {
        let Some(root) = resolve_elevated_install_root(&cli_exe) else {
            return 3;
        };
        cmd.env("ADPI_INSTALL_ROOT", root);
    }
    hide_console_window(&mut cmd);
    match cmd.output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            classify_elevated_helper_exit_code(action, output.status.success(), &stdout, &stderr)
        }
        Err(_) => 1,
    }
}

#[cfg(windows)]
fn hide_console_window(cmd: &mut ProcessCommand) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console_window(_cmd: &mut ProcessCommand) {}

fn is_unc_or_nul(raw: &str) -> bool {
    if raw.contains('\0') {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/')
}

fn has_reparse_point_ancestor(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        for ancestor in path.ancestors() {
            if ancestor.parent().is_none() {
                // Skip filesystem root (e.g. `C:\`).
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
                return true;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    false
}

fn is_safe_local_file(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.is_empty() || is_unc_or_nul(&raw) || !path.is_absolute() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if has_reparse_point_ancestor(path) {
        return false;
    }
    true
}

#[cfg(windows)]
fn run_elevated_self_action(
    action: CliAction,
    verb: &str,
    cancel: &AtomicBool,
) -> Result<CliOutput, String> {
    const SCRIPT: &str = "\
try {\
$p = Start-Process -FilePath $env:ADPI_ELEVATE_EXE -ArgumentList @('--elevated-action', $env:ADPI_ELEVATE_ACTION) -Verb RunAs -Wait -PassThru;\
if ($null -eq $p) { exit 1 };\
exit $p.ExitCode\
} catch [System.ComponentModel.Win32Exception] {\
if ($_.Exception.NativeErrorCode -eq 1223) { exit 1223 };\
throw\
} catch {\
if ($_.Exception.InnerException -and $_.Exception.InnerException.NativeErrorCode -eq 1223) { exit 1223 };\
throw\
}";

    let current_exe =
        std::env::current_exe().map_err(|err| format!("failed to resolve current_exe: {err}"))?;
    if !is_safe_local_file(&current_exe) {
        return Err("небезопасный путь к исполняемому файлу GUI".to_owned());
    }
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| "переменная SystemRoot не задана".to_owned())?;
    let sys_root_path = PathBuf::from(sys_root);
    let sys_root_str = sys_root_path.to_string_lossy();
    if is_unc_or_nul(&sys_root_str) || !sys_root_path.is_absolute() {
        return Err("переменная SystemRoot должна быть абсолютным путём".to_owned());
    }
    let ps_exe = sys_root_path
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !is_safe_local_file(&ps_exe) {
        return Err(format!(
            "системный PowerShell не найден или небезопасен: {}",
            ps_exe.display()
        ));
    }

    let mut cmd = ProcessCommand::new(&ps_exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        SCRIPT,
    ])
    .env("ADPI_ELEVATE_EXE", &current_exe)
    .env("ADPI_ELEVATE_ACTION", verb)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    hide_console_window(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("не удалось запросить права администратора (UAC): {err}"))?;

    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Err("Операция отменена пользователем".to_owned());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("ошибка ожидания UAC-процесса: {err}"));
            }
        }
    };

    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let stderr_str = String::from_utf8_lossy(&stderr_bytes);
    match status.code() {
        Some(code) => Ok(elevated_exit_code_to_output(action, code, &stderr_str)),
        None => Ok(elevated_exit_code_to_output(action, 1, &stderr_str)),
    }
}

/// Trait for executing `CliAction` safely (mockable in headless unit tests).
pub trait CliRunner: Send {
    /// Runs the given action without shell interpolation.
    fn run(&self, action: CliAction) -> Result<CliOutput, String>;

    /// Runs the given action with optional `--profile` argument (for Clash actions).
    fn run_with_profile(
        &self,
        action: CliAction,
        _profile_path: Option<&str>,
    ) -> Result<CliOutput, String> {
        self.run(action)
    }

    /// Runs the given action with optional profile/service options and cooperative cancellation.
    fn run_cancellable(
        &self,
        action: CliAction,
        profile_path: Option<&str>,
        _calibrate_target: CalibrateTarget,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        self.run_with_profile(action, profile_path)
    }

    /// Runs the given action with optional profile, calibration target, Clash services CSV, and cancellation.
    fn run_cancellable_with_clash_services(
        &self,
        action: CliAction,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
        _clash_services: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        self.run_cancellable(action, profile_path, calibrate_target, cancel)
    }

    /// Runs `adpi-cli diagnose <domain> --json` with cooperative cancellation.
    fn run_diagnose_domain(&self, _domain: &str, cancel: &AtomicBool) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        Err("проверка одного домена не поддерживается данным исполнителем".to_owned())
    }

    /// Runs `adpi-cli domains add/remove <domain>` for a validated user domain (`U02`).
    fn run_user_domain(
        &self,
        _action: CliAction,
        _domain: &str,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        Err("управление своими доменами не поддерживается данным исполнителем".to_owned())
    }
}

/// Production `CliRunner` that invokes `adpi-cli` directly via `std::process::Command`.
#[derive(Clone, Debug)]
pub struct ProcessCliRunner {
    executable: PathBuf,
}

impl ProcessCliRunner {
    /// Resolves `adpi-cli.exe` beside the current executable, falling back to `adpi-cli` on `PATH`.
    #[must_use]
    pub fn discover() -> Self {
        let exe_name = if cfg!(windows) {
            "adpi-cli.exe"
        } else {
            "adpi-cli"
        };
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(|dir| dir.join(exe_name)))
            .filter(|path| path.is_file());
        Self {
            executable: sibling.unwrap_or_else(|| PathBuf::from(exe_name)),
        }
    }

    /// Creates a runner bound to an explicit executable path.
    #[must_use]
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
        }
    }

    /// Returns the resolved executable path.
    #[must_use]
    pub fn executable(&self) -> &PathBuf {
        &self.executable
    }
}

impl CliRunner for ProcessCliRunner {
    fn run(&self, action: CliAction) -> Result<CliOutput, String> {
        self.run_with_profile(action, None)
    }

    fn run_with_profile(
        &self,
        action: CliAction,
        profile_path: Option<&str>,
    ) -> Result<CliOutput, String> {
        let cancel = AtomicBool::new(false);
        self.run_cancellable(action, profile_path, CalibrateTarget::All, &cancel)
    }

    fn run_cancellable(
        &self,
        action: CliAction,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        self.run_cancellable_with_clash_services(
            action,
            profile_path,
            calibrate_target,
            None,
            cancel,
        )
    }

    fn run_cancellable_with_clash_services(
        &self,
        action: CliAction,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
        clash_services: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        let args = action.args_with_clash_services(profile_path, calibrate_target, clash_services);
        self.run_raw_args(action, &args, cancel)
    }

    fn run_diagnose_domain(&self, domain: &str, cancel: &AtomicBool) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        if domain.starts_with('-') || domain.parse::<std::net::IpAddr>().is_ok() {
            return Err("недопустимый аргумент домена".to_owned());
        }
        let parsed =
            adpi_model::DomainName::parse(domain).map_err(|_| "недопустимый домен".to_owned())?;
        let clean = parsed.as_str();
        if !clean.contains('.') {
            return Err("недопустимый домен".to_owned());
        }
        let args = vec!["diagnose".to_owned(), clean.to_owned(), "--json".to_owned()];
        self.run_raw_args(CliAction::Diagnose, &args, cancel)
    }

    fn run_user_domain(
        &self,
        action: CliAction,
        domain: &str,
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        let sub = match action {
            CliAction::DomainsAdd => "add",
            CliAction::DomainsRemove => "remove",
            _ => return Err("недопустимая операция доменов".to_owned()),
        };
        let clean = crate::state::GuiState::validate_user_domain(domain).map_err(str::to_owned)?;
        let args = vec!["domains".to_owned(), sub.to_owned(), clean];
        self.run_raw_args(action, &args, cancel)
    }
}

impl ProcessCliRunner {
    fn run_raw_args(
        &self,
        action: CliAction,
        args: &[String],
        cancel: &AtomicBool,
    ) -> Result<CliOutput, String> {
        let mut cmd = ProcessCommand::new(&self.executable);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.env_remove("ADPI_INSTALL_ROOT");
        if matches!(
            action,
            CliAction::UpdateCheck | CliAction::UpdateApply | CliAction::UpdateSetup
        ) {
            if let Some(root) = resolve_install_root_for_cli(
                &self.executable,
                std::env::var_os("ADPI_INSTALL_ROOT").as_deref(),
                std::env::var_os("ProgramFiles").as_deref(),
            ) {
                cmd.env("ADPI_INSTALL_ROOT", root);
            }
        }
        hide_console_window(&mut cmd);
        let timeout = cli_action_timeout(action);
        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to launch {}: {err}", self.executable.display()))?;

        let stdout_handle = child.stdout.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });
        let stderr_handle = child.stderr.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });

        let status = loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err("Операция отменена пользователем".to_owned());
            }
            if let Some(timeout) = timeout {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "Превышено время ожидания операции «{}» ({} с).",
                        action.label(),
                        timeout.as_secs()
                    ));
                }
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "failed to wait for {}: {err}",
                        self.executable.display()
                    ));
                }
            }
        };

        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        let output = CliOutput {
            success: status.success(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        };
        if !output.success {
            let elevated_verb = if action == CliAction::CalibrateApply {
                args.windows(2)
                    .find(|pair| pair[0] == "--service")
                    .and_then(|pair| match pair[1].as_str() {
                        "all" => Some(CalibrateTarget::All),
                        "youtube" => Some(CalibrateTarget::YouTube),
                        "discord" => Some(CalibrateTarget::Discord),
                        "roblox" => Some(CalibrateTarget::Roblox),
                        "x" => Some(CalibrateTarget::X),
                        _ => None,
                    })
                    .and_then(|target| action.elevated_verb_with_target(target))
            } else {
                action.elevated_verb()
            };
            if let Some(verb) = elevated_verb {
                if output_requires_admin(&output) && !cancel.load(Ordering::Relaxed) {
                    #[cfg(windows)]
                    return run_elevated_self_action(action, verb, cancel);
                    #[cfg(not(windows))]
                    let _ = verb;
                }
            }
        }
        Ok(output)
    }
}

/// Opens a native Windows Explorer file picker for `.yaml` / `.yml` files without `unsafe` or new crates.
/// The optional initial directory is passed strictly via the `ADPI_PICKER_DIR` env variable.
pub fn pick_yaml_file_dialog(initial_dir: Option<&Path>) -> Result<Option<String>, String> {
    if !cfg!(windows) {
        return Err("Системный выбор файла поддерживается только на Windows".to_owned());
    }
    const SCRIPT: &str = "\
Add-Type -AssemblyName System.Windows.Forms | Out-Null;\
Add-Type -AssemblyName System.Drawing | Out-Null;\
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;\
$owner = New-Object System.Windows.Forms.Form;\
$d = $null;\
try {\
$owner.TopMost = $true;\
$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual;\
$owner.Location = New-Object System.Drawing.Point(-32000, -32000);\
$owner.Size = New-Object System.Drawing.Size(1, 1);\
$owner.ShowInTaskbar = $false;\
$d = New-Object System.Windows.Forms.OpenFileDialog;\
$d.Title = 'Выберите профиль Clash Verge (.yaml)';\
$d.Filter = 'YAML файлы (*.yaml;*.yml)|*.yaml;*.yml|Все файлы (*.*)|*.*';\
if ($env:ADPI_PICKER_DIR -and (Test-Path -LiteralPath $env:ADPI_PICKER_DIR)) { $d.InitialDirectory = $env:ADPI_PICKER_DIR };\
if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }\
} finally { if ($d) { $d.Dispose() }; $owner.Dispose() }";

    let ps_exe = system_powershell_path()?;
    let mut cmd = ProcessCommand::new(ps_exe);
    cmd.stdin(Stdio::null()).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-WindowStyle",
        "Hidden",
        "-Command",
        SCRIPT,
    ]);
    hide_console_window(&mut cmd);
    if let Some(dir) = initial_dir.filter(|d| d.is_dir()) {
        cmd.env("ADPI_PICKER_DIR", dir);
    } else {
        cmd.env_remove("ADPI_PICKER_DIR");
    }
    let output = cmd
        .output()
        .map_err(|err| format!("не удалось открыть проводник выбора файла: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ошибка диалога выбора файла: {}", stderr.trim()));
    }
    let selected = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if selected.is_empty() {
        Ok(None)
    } else {
        Ok(Some(selected))
    }
}

/// Reveals an existing local file in Windows Explorer without shell interpolation.
/// Rejects UNC paths, NUL bytes, quotes, reparse points, and missing files; resolves `explorer.exe` strictly from `SystemRoot`.
pub fn reveal_file_in_explorer(raw_path: &str) -> Result<(), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('"') {
        return Err("путь к файлу не указан или небезопасен".to_owned());
    }
    if is_unc_or_nul(trimmed) {
        return Err("сетевые UNC-пути не поддерживаются".to_owned());
    }
    let target = PathBuf::from(trimmed);
    if !target.is_absolute() {
        return Err("путь к файлу должен быть абсолютным".to_owned());
    }
    if !is_safe_local_file(&target) {
        return Err(format!("файл не найден или недоступен: {trimmed}"));
    }
    if !cfg!(windows) {
        return Err("открытие папки поддерживается только на Windows".to_owned());
    }
    let explorer = system_explorer_path()?;
    let mut cmd = ProcessCommand::new(explorer);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/select,\"{trimmed}\""));
    }
    #[cfg(not(windows))]
    {
        cmd.arg(format!("/select,{trimmed}"));
    }
    cmd.spawn()
        .map_err(|err| format!("не удалось открыть папку: {err}"))?;
    Ok(())
}

pub(crate) fn cli_action_timeout(action: CliAction) -> Option<Duration> {
    match action {
        CliAction::Status
        | CliAction::ListSelection
        | CliAction::AutostartStatus
        | CliAction::ClashStatus
        | CliAction::ClashSetup
        | CliAction::ClashRestore
        | CliAction::ClashRestoreFromBackup => Some(Duration::from_secs(15)),
        CliAction::StartService
        | CliAction::StopService
        | CliAction::Pause
        | CliAction::Resume
        | CliAction::AutostartEnable
        | CliAction::AutostartDisable
        | CliAction::UpdateCheck
        | CliAction::DoctorIssue => Some(Duration::from_secs(60)),
        CliAction::Diagnose | CliAction::Calibrate | CliAction::CalibrateApply => {
            Some(Duration::from_secs(180))
        }
        CliAction::DomainsAdd
        | CliAction::DomainsRemove
        | CliAction::VoiceEnable
        | CliAction::VoiceDisable => Some(Duration::from_secs(30)),
        CliAction::UpdateSetup => Some(Duration::from_secs(360)),
        CliAction::UpdateApply => None,
    }
}

fn system_powershell_path() -> Result<PathBuf, String> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| "переменная SystemRoot не задана".to_owned())?;
    let sys_root_str = sys_root.to_string_lossy();
    if sys_root_str.is_empty() || is_unc_or_nul(&sys_root_str) {
        return Err("переменная SystemRoot содержит небезопасный путь".to_owned());
    }
    let sys_root_path = PathBuf::from(sys_root);
    if !sys_root_path.is_absolute() {
        return Err("переменная SystemRoot должна быть абсолютным путём".to_owned());
    }
    let ps_exe = sys_root_path
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !is_safe_local_file(&ps_exe) {
        return Err(format!(
            "системный PowerShell не найден: {}",
            ps_exe.display()
        ));
    }
    Ok(ps_exe)
}

/// Official GitHub releases page for downloading `AdaptiveDPI-Setup.exe`.
pub const RELEASES_LATEST_URL: &str = "https://github.com/RomaFka28/AdaptiveDPI/releases/latest";

fn system_explorer_path() -> Result<PathBuf, String> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| "переменная SystemRoot не задана".to_owned())?;
    let sys_root_path = PathBuf::from(sys_root);
    let sys_root_str = sys_root_path.to_string_lossy();
    if is_unc_or_nul(&sys_root_str) || !sys_root_path.is_absolute() {
        return Err("переменная SystemRoot должна быть абсолютным путём".to_owned());
    }
    let explorer = sys_root_path.join("explorer.exe");
    if !is_safe_local_file(&explorer) {
        return Err(format!("explorer.exe не найден: {}", explorer.display()));
    }
    Ok(explorer)
}

/// Opens `%ProgramData%\AdaptiveDPI` in Windows Explorer without shell interpolation.
pub fn open_settings_folder() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("открытие папки настроек поддерживается только на Windows".to_owned());
    }
    let program_data = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "переменная ProgramData не задана".to_owned())?;
    let folder = PathBuf::from(program_data).join("AdaptiveDPI");
    let raw = folder.to_string_lossy();
    if is_unc_or_nul(&raw)
        || !folder.is_absolute()
        || !folder.is_dir()
        || has_reparse_point_ancestor(&folder)
    {
        return Err(format!("папка настроек не найдена: {}", folder.display()));
    }
    let explorer = system_explorer_path()?;
    ProcessCommand::new(explorer)
        .arg(&folder)
        .spawn()
        .map_err(|err| format!("не удалось открыть папку настроек: {err}"))?;
    Ok(())
}

/// Returns `%LOCALAPPDATA%\AdaptiveDPI\updates` when `LOCALAPPDATA` is set.
#[must_use]
pub fn updates_download_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("AdaptiveDPI").join("updates"))
}

/// Validates that `raw_path` is a safe local `AdaptiveDPI-Setup-*.exe` strictly inside `updates_dir`.
pub fn validate_downloaded_setup_path(
    raw_path: &str,
    updates_dir: &Path,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || is_unc_or_nul(trimmed) {
        return Err("некорректный путь к файлу установщика".to_owned());
    }
    let candidate = PathBuf::from(trimmed);
    if !candidate.is_absolute() {
        return Err("путь к установщику должен быть абсолютным".to_owned());
    }
    if !is_safe_local_file(&candidate) {
        return Err("файл установщика не найден или содержит небезопасные ссылки".to_owned());
    }
    let file_name = candidate.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !file_name.starts_with("AdaptiveDPI-Setup-")
        || !file_name.to_ascii_lowercase().ends_with(".exe")
    {
        return Err("неожиданное имя файла установщика".to_owned());
    }
    if has_reparse_point_ancestor(updates_dir) {
        return Err("каталог обновлений содержит ссылку или точку повторной обработки".to_owned());
    }
    let canon_dir = std::fs::canonicalize(updates_dir)
        .map_err(|err| format!("папка обновлений недоступна: {err}"))?;
    let canon_file = std::fs::canonicalize(&candidate)
        .map_err(|err| format!("файл установщика недоступен: {err}"))?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        return Err("установщик должен находиться в папке обновлений AdaptiveDPI".to_owned());
    }
    Ok(candidate)
}

/// Validates and launches a downloaded `AdaptiveDPI-Setup-vX.Y.Z.exe` from `%LOCALAPPDATA%\AdaptiveDPI\updates`.
pub fn launch_downloaded_setup(raw_path: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("запуск установщика поддерживается только на Windows".to_owned());
    }
    let updates_dir =
        updates_download_dir().ok_or_else(|| "переменная LOCALAPPDATA не задана".to_owned())?;
    let validated = validate_downloaded_setup_path(raw_path, &updates_dir)?;
    ProcessCommand::new(&validated)
        .spawn()
        .map_err(|err| format!("не удалось запустить установщик: {err}"))?;
    Ok(())
}

/// Best-effort cleanup of stale `AdaptiveDPI-Setup-*.exe` files (> 1 hour old) in `%LOCALAPPDATA%\AdaptiveDPI\updates`.
pub fn cleanup_stale_downloaded_setups() {
    let Some(updates_dir) = updates_download_dir() else {
        return;
    };
    if !updates_dir.is_dir() || has_reparse_point_ancestor(&updates_dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&updates_dir) else {
        return;
    };
    let max_age = std::time::Duration::from_secs(3600);
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("AdaptiveDPI-Setup-")
            || !name_str.to_ascii_lowercase().ends_with(".exe")
        {
            continue;
        }
        if !is_safe_local_file(&path) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).is_ok_and(|age| age > max_age) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Opens the latest AdaptiveDPI GitHub releases page via `SystemRoot\explorer.exe`.
pub fn open_releases_page() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("открытие ссылки поддерживается только на Windows".to_owned());
    }
    let explorer = system_explorer_path()?;
    ProcessCommand::new(explorer)
        .arg(RELEASES_LATEST_URL)
        .spawn()
        .map_err(|err| format!("не удалось открыть страницу релизов: {err}"))?;
    Ok(())
}

/// Launches the installed `adpi-setup.exe --uninstall` from the install root.
///
/// Prefers the authoritative `%ProgramFiles%\AdaptiveDPI\adpi-setup.exe`, falling back to
/// `<current_exe>/../../adpi-setup.exe` only when `ProgramFiles` is unset. Rejects UNC and
/// reparse-point paths (including ancestors).
pub fn launch_installed_uninstaller() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("удаление поддерживается только на Windows".to_owned());
    }
    let mut candidates = Vec::new();
    if let Some(pf) = std::env::var_os("ProgramFiles").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(pf).join("AdaptiveDPI").join("adpi-setup.exe"));
    } else if let Ok(exe) = std::env::current_exe() {
        if let Some(root) = exe.parent().and_then(Path::parent) {
            candidates.push(root.join("adpi-setup.exe"));
        }
    }

    let setup_exe = candidates
        .into_iter()
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("adpi-setup.exe"))
                && is_safe_local_file(path)
        })
        .ok_or_else(|| {
            "установщик adpi-setup.exe не найден. Удалите AdaptiveDPI через «Параметры → Приложения»."
                .to_owned()
        })?;

    ProcessCommand::new(&setup_exe)
        .arg("--uninstall")
        .spawn()
        .map_err(|err| format!("не удалось запустить удаление: {err}"))?;
    Ok(())
}
