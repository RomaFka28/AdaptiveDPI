//! Safe IPC protocol client and fixed-argument `adpi-cli` runner.

use std::fmt;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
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

/// Fixed, non-shell actions executed through `adpi-cli` (no elevation or arbitrary arguments).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliAction {
    /// Query current service status (`status --json`).
    Status,
    /// Query domain selection entries (`domains list --selection --json`).
    ListSelection,
    /// Pause DPI processing (`pause --json`).
    Pause,
    /// Resume DPI processing (`resume --json`).
    Resume,
    /// Check Clash Verge status (`clash status --json`).
    ClashStatus,
    /// Patch Clash Verge profile with DIRECT rules (`clash patch`).
    ClashSetup,
    /// Restore Clash Verge profile from AdaptiveDPI backup (`clash restore`).
    ClashRestore,
    /// Run read-only DPI diagnostic suite (`diagnose --suite --json`).
    Diagnose,
    /// Run non-destructive calibration dry-run (`calibrate --service all --json`).
    Calibrate,
    /// Collect redacted doctor output for an issue (`doctor --issue`).
    DoctorIssue,
}

impl CliAction {
    /// Returns the fixed argv slice passed directly to `adpi-cli`.
    #[must_use]
    pub const fn args(self) -> &'static [&'static str] {
        match self {
            Self::Status => &["status", "--json"],
            Self::ListSelection => &["domains", "list", "--selection", "--json"],
            Self::Pause => &["pause", "--json"],
            Self::Resume => &["resume", "--json"],
            Self::ClashStatus => &["clash", "status", "--json"],
            Self::ClashSetup => &["clash", "patch"],
            Self::ClashRestore => &["clash", "restore"],
            Self::Diagnose => &["diagnose", "--suite", "--json"],
            Self::Calibrate => &["calibrate", "--service", "all", "--json"],
            Self::DoctorIssue => &["doctor", "--issue"],
        }
    }

    /// Returns a human-readable label for logs and UI feedback.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Status => "Статус",
            Self::ListSelection => "Выбор стратегий",
            Self::Pause => "Пауза",
            Self::Resume => "Возобновить",
            Self::ClashStatus => "Статус Clash Verge",
            Self::ClashSetup => "Настроить с Clash Verge",
            Self::ClashRestore => "Откатить Clash Verge",
            Self::Diagnose => "Диагностика",
            Self::Calibrate => "Калибровка",
            Self::DoctorIssue => "Отчёт для Issue",
        }
    }

    /// Builds argv with optional `--profile <path>` appended for Clash actions.
    #[must_use]
    pub fn args_with_profile(self, profile_path: Option<&str>) -> Vec<String> {
        let mut args: Vec<String> = self.args().iter().map(|s| (*s).to_owned()).collect();
        if matches!(
            self,
            Self::ClashStatus | Self::ClashSetup | Self::ClashRestore
        ) {
            if let Some(path) = profile_path.map(str::trim).filter(|p| !p.is_empty()) {
                args.push("--profile".to_owned());
                args.push(path.to_owned());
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
        let args = action.args_with_profile(profile_path);
        let output = ProcessCommand::new(&self.executable)
            .args(&args)
            .output()
            .map_err(|err| format!("failed to launch {}: {err}", self.executable.display()))?;
        Ok(CliOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
