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
        self.args_with_options(profile_path, CalibrateTarget::All)
    }

    /// Builds argv with optional `--profile <path>` (Clash) and `--service <target>` (Calibrate).
    #[must_use]
    pub fn args_with_options(
        self,
        profile_path: Option<&str>,
        calibrate_target: CalibrateTarget,
    ) -> Vec<String> {
        if self == Self::Calibrate {
            return vec![
                "calibrate".to_owned(),
                "--service".to_owned(),
                calibrate_target.as_cli_value().to_owned(),
                "--json".to_owned(),
            ];
        }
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
        if cancel.load(Ordering::Relaxed) {
            return Err("Операция отменена пользователем".to_owned());
        }
        let args = action.args_with_options(profile_path, calibrate_target);
        let mut child = ProcessCommand::new(&self.executable)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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

        Ok(CliOutput {
            success: status.success(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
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

    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| "переменная SystemRoot не задана".to_owned())?;
    let sys_root_path = PathBuf::from(sys_root);
    if !sys_root_path.is_absolute() {
        return Err("переменная SystemRoot должна быть абсолютным путём".to_owned());
    }
    let ps_exe = sys_root_path
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !ps_exe.is_file() {
        return Err(format!(
            "системный PowerShell не найден: {}",
            ps_exe.display()
        ));
    }
    let mut cmd = ProcessCommand::new(ps_exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-WindowStyle",
        "Hidden",
        "-Command",
        SCRIPT,
    ]);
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
/// Rejects UNC paths, NUL bytes, and missing files; resolves `explorer.exe` strictly from `SystemRoot`.
pub fn reveal_file_in_explorer(raw_path: &str) -> Result<(), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("путь к файлу не указан".to_owned());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/') {
        return Err("сетевые UNC-пути не поддерживаются".to_owned());
    }
    let target = PathBuf::from(trimmed);
    if !target.is_absolute() {
        return Err("путь к файлу должен быть абсолютным".to_owned());
    }
    if !target.is_file() {
        return Err(format!("файл не найден: {trimmed}"));
    }
    if !cfg!(windows) {
        return Err("открытие папки поддерживается только на Windows".to_owned());
    }
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .ok_or_else(|| "переменная SystemRoot не задана".to_owned())?;
    let sys_root_path = PathBuf::from(sys_root);
    if !sys_root_path.is_absolute() {
        return Err("переменная SystemRoot должна быть абсолютным путём".to_owned());
    }
    let explorer = sys_root_path.join("explorer.exe");
    if !explorer.is_file() {
        return Err(format!("explorer.exe не найден: {}", explorer.display()));
    }
    let select_arg = format!("/select,{trimmed}");
    ProcessCommand::new(explorer)
        .arg(select_arg)
        .spawn()
        .map_err(|err| format!("не удалось открыть папку: {err}"))?;
    Ok(())
}
