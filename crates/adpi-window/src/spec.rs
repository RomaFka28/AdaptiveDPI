//! Strict argument and environment parsing for one window.
//!
//! Every value is required unless it has an explicit default. A value may come
//! from its flag or from the matching `ADPI_WINDOW_*` environment variable; a
//! conflicting pair is an error, and an unknown `ADPI_WINDOW_*` variable is
//! rejected so a typo never silently changes the window. Validation has no
//! side effects: no file is created, no service is touched.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::text::{display_path, is_ascii_text, parse_hex_exact, sanitize};

/// Prefix reserved for this binary's environment inputs.
pub const ENV_PREFIX: &str = "ADPI_WINDOW_";

/// Maximum accepted window identifier length in bytes.
pub const MAX_WINDOW_ID_BYTES: usize = 64;

/// Lower bound of the probe timeout.
pub const MIN_PROBE_TIMEOUT_MS: u64 = 100;

/// Upper bound of the probe timeout.
pub const MAX_PROBE_TIMEOUT_MS: u64 = 600_000;

/// Lower bound of one CLI command timeout.
pub const MIN_COMMAND_TIMEOUT_MS: u64 = 1_000;

/// Upper bound of one CLI command timeout.
pub const MAX_COMMAND_TIMEOUT_MS: u64 = 600_000;

/// Length of a SHA-256 digest in hexadecimal characters.
pub const HASH_HEX_LEN: usize = 64;

/// Length of a Git commit id in hexadecimal characters.
pub const COMMIT_HEX_LEN: usize = 40;

/// Length of a generated nonce in hexadecimal characters (16 bytes).
pub const NONCE_HEX_LEN: usize = 32;

/// Maximum accepted filter id length in bytes.
pub const MAX_FILTER_ID_BYTES: usize = 64;

/// Maximum number of repeatable probe arguments.
pub const MAX_PROBE_ARGS: usize = 16;

/// Maximum length of one probe argument in bytes.
pub const MAX_PROBE_ARG_BYTES: usize = 256;

/// Environment spelling of the repeatable probe arguments (one per line).
pub const PROBE_ARGS_ENV: &str = "ADPI_WINDOW_PROBE_ARGS";

/// `--flag` to environment variable mapping. Any environment key with
/// [ENV_PREFIX] that is absent here is rejected.
const FLAG_ENV: &[(&str, &str)] = &[
    ("--mode", "ADPI_WINDOW_MODE"),
    ("--window-id", "ADPI_WINDOW_ID"),
    ("--commit", "ADPI_WINDOW_COMMIT"),
    ("--binary", "ADPI_WINDOW_BINARY"),
    ("--binary-sha256", "ADPI_WINDOW_BINARY_SHA256"),
    ("--windivert-zip", "ADPI_WINDOW_WINDIVERT_ZIP"),
    ("--windivert-zip-sha256", "ADPI_WINDOW_WINDIVERT_ZIP_SHA256"),
    ("--output-dir", "ADPI_WINDOW_OUTPUT_DIR"),
    ("--probe", "ADPI_WINDOW_PROBE"),
    ("--probe-sha256", "ADPI_WINDOW_PROBE_SHA256"),
    ("--probe-arg", PROBE_ARGS_ENV),
    ("--probe-timeout-ms", "ADPI_WINDOW_PROBE_TIMEOUT_MS"),
    ("--windivert-verifier", "ADPI_WINDOW_WINDIVERT_VERIFIER"),
    (
        "--windivert-verifier-root",
        "ADPI_WINDOW_WINDIVERT_VERIFIER_ROOT",
    ),
    ("--cli", "ADPI_WINDOW_CLI"),
    ("--cli-sha256", "ADPI_WINDOW_CLI_SHA256"),
    ("--command-timeout-ms", "ADPI_WINDOW_COMMAND_TIMEOUT_MS"),
    ("--config-version", "ADPI_WINDOW_CONFIG_VERSION"),
    ("--filter-id", "ADPI_WINDOW_FILTER_ID"),
    ("--nonce", "ADPI_WINDOW_NONCE"),
];

/// Exact message when `--mode live` (or `--mode dry-run`) is rejected by a
/// packaging-only build.
pub const LIVE_DISABLED_MESSAGE: &str =
    "live mode requires the live-window build (live-mode feature with debug assertions); this binary is packaging-only";

/// Exact message when the live-window build is used without the explicit
/// per-run opt-in. The build is capable, but live stays non-default: the
/// operator must set the variable for this invocation.
pub const LIVE_OPT_IN_MESSAGE: &str =
    "live mode requires ADPI_WINDOW_ALLOW_LIVE=1 in this live-window build";

/// Build opt-in that lets a live-window build exercise the live parse path.
///
/// The value must be exactly `1`, and [`crate::live_opt_in_available`] must
/// be true for this build. Release packaging never enables the `live-mode`
/// Cargo feature, so live mode is rejected before any side effect in every
/// shipped binary even when the variable is set.
pub const LIVE_OPT_IN_ENV: &str = "ADPI_WINDOW_ALLOW_LIVE";

/// True only in a build with the explicit, non-default `live-mode` Cargo
/// feature **and** debug assertions enabled.
///
/// The default suite never enables the feature, so `--mode live` fails closed
/// at parse time there; live-transition tests run under
/// `cargo test --features live-mode`. The `debug_assertions` requirement is a
/// second, independent packaging gate: even if someone enables the feature in
/// a profile that strips assertions, this predicate stays false.
///
/// The single supported owner-present live-window build keeps assertions on
/// in the release profile:
///
/// ```text
/// $env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = 'true'
/// cargo build --release --locked --features live-mode -p adpi-window --bin adpi-window
/// ```
///
/// Release packaging builds without the feature and rejects an explicit
/// release `live-mode` build without assertions at compile time (see
/// `compile_error!` in `lib.rs`), so a shipped package can never run live.
#[must_use]
pub const fn live_opt_in_available() -> bool {
    cfg!(all(debug_assertions, feature = "live-mode"))
}

/// Requested window mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Read-only checks; never creates the staging directory and never asks
    /// for elevation.
    Preflight,
    /// Full maintenance window; requires elevation and performs the
    /// install/probe/cleanup sequence. Parse rejects it unless the
    /// [`LIVE_OPT_IN_ENV`] opt-in is set in a live-window build.
    Live,
    /// Test-only rehearsal of the live sequence against in-process fakes and
    /// a harmless probe helper: no elevation, no SCM, no driver, no network.
    /// Gated exactly like [`Self::Live`].
    DryRun,
}

impl Mode {
    /// Stable text used in diagnostics and evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Live => "live",
            Self::DryRun => "dry-run",
        }
    }

    /// True for the modes that execute the live transition sequence.
    #[must_use]
    pub const fn is_executing(self) -> bool {
        matches!(self, Self::Live | Self::DryRun)
    }
}

/// Parsed invocation: either help output or a validated window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// Print usage and exit successfully.
    Help,
    /// Run this window.
    Run(Box<WindowSpec>),
}

/// One validated window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowSpec {
    /// Preflight or live.
    pub mode: Mode,
    /// Operator-supplied window identifier.
    pub window_id: String,
    /// Candidate Git commit, 40 lowercase hexadecimal characters.
    pub commit: String,
    /// Prebuilt candidate service binary.
    pub binary: PathBuf,
    /// Pinned SHA-256 of the candidate binary.
    pub binary_sha256: String,
    /// Official WinDivert ZIP handed to the CLI through its environment.
    pub windivert_zip: PathBuf,
    /// Pinned SHA-256 of the WinDivert ZIP.
    pub windivert_zip_sha256: String,
    /// Directory that receives the exclusive staging tree.
    pub output_dir: PathBuf,
    /// Prebuilt probe binary.
    pub probe: PathBuf,
    /// Pinned SHA-256 of the probe binary.
    pub probe_sha256: String,
    /// Validated arguments handed to the probe; a bare binary cannot run.
    pub probe_args: Vec<String>,
    /// WinDivert verifier script handed to the CLI on install.
    pub windivert_verifier: PathBuf,
    /// Protected root the verifier script must live under.
    pub windivert_verifier_root: PathBuf,
    /// Bound on the probe wait.
    pub probe_timeout: Duration,
    /// Prebuilt `adpi-cli` binary.
    pub cli: PathBuf,
    /// Pinned SHA-256 of the CLI binary.
    pub cli_sha256: String,
    /// Bound on one CLI command.
    pub command_timeout: Duration,
    /// Optional expected configuration version. The live gate binds the
    /// configuration version **observed** in `adpi-cli status --json`; when
    /// this value is supplied and the observed version differs, the window
    /// fails closed instead of silently ignoring the operator pin.
    pub config_version: Option<u64>,
    /// Optional expected filter id. The real status document carries no
    /// filter id, so evidence binds one only when the observed document
    /// reports it; an operator value is never treated as observed.
    pub filter_id: Option<String>,
    /// Optional operator-supplied nonce; `live` generates one when absent.
    pub nonce: Option<String>,
}

impl WindowSpec {
    /// Elevation is required only for a real window.
    #[must_use]
    pub const fn requires_elevation(&self) -> bool {
        matches!(self.mode, Mode::Live)
    }

    /// True for the test-only rehearsal mode.
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        matches!(self.mode, Mode::DryRun)
    }
}

/// Argument or environment validation failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgError(String);

impl ArgError {
    fn new(message: impl Into<String>) -> Self {
        Self(sanitize(&message.into()))
    }

    /// Message without a prefix; always ASCII.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ArgError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ArgError {}

/// Parses flags and environment into an invocation.
///
/// `repository_root` is the discovered repository directory; `None` (no
/// checkout discoverable from the working directory or executable) is refused,
/// because window paths cannot be verified outside a checkout. Paths inside
/// the repository are rejected because a live window must not stage into its
/// own repository.
///
/// # Errors
///
/// Returns [ArgError] with a precise, ASCII message for an unknown, duplicate,
/// missing or out-of-range value, for an undiscoverable repository root, and
/// for a path inside the repository.
pub fn parse(
    args: &[String],
    environment: &BTreeMap<String, String>,
    repository_root: Option<&Path>,
) -> Result<Invocation, ArgError> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        return Ok(Invocation::Help);
    }
    // No trust anchor, no window: without a discoverable checkout the
    // repository-containment check below could not verify any path, so
    // parsing refuses before any other validation or side effect.
    let repository_root = repository_root.ok_or_else(|| {
        ArgError::new(
            "no repository checkout was discovered from the working directory or executable; \
             refusing to run because window paths cannot be verified outside a checkout",
        )
    })?;

    let mut values: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut probe_args: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        let Some(body) = argument.strip_prefix("--") else {
            return Err(ArgError::new(format!(
                "unexpected positional argument '{}'; every value is passed with a flag",
                sanitize(argument)
            )));
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (body, None),
        };
        let Some(flag) = FLAG_ENV
            .iter()
            .map(|(flag, _)| *flag)
            .find(|flag| flag.trim_start_matches('-') == name)
        else {
            return Err(ArgError::new(format!(
                "unknown argument '--{name}'; run with --help to see the accepted arguments"
            )));
        };
        let value = match inline {
            Some(value) => value,
            None => {
                index += 1;
                let Some(next) = args.get(index) else {
                    return Err(ArgError::new(missing_value(flag)));
                };
                // Probe arguments legitimately begin with `--` (curl flags).
                if next.starts_with("--") && flag != "--probe-arg" {
                    return Err(ArgError::new(missing_value(flag)));
                }
                next.clone()
            }
        };
        if value.is_empty() {
            return Err(ArgError::new(format!("argument '{flag}' is empty")));
        }
        if flag == "--probe-arg" {
            probe_args.push(value);
            index += 1;
            continue;
        }
        if values.insert(flag, value).is_some() {
            return Err(ArgError::new(format!(
                "argument '{flag}' is given more than once"
            )));
        }
        index += 1;
    }

    for key in environment.keys() {
        if key.starts_with(ENV_PREFIX)
            && *key != LIVE_OPT_IN_ENV
            && !FLAG_ENV.iter().any(|(_, env)| env == key)
        {
            return Err(ArgError::new(format!(
                "unknown environment variable '{key}'; reserved prefix is {ENV_PREFIX}"
            )));
        }
    }
    for (flag, env_name) in FLAG_ENV {
        if *flag == "--probe-arg" {
            continue;
        }
        let Some(env_value) = environment.get(*env_name) else {
            continue;
        };
        match values.get(*flag) {
            Some(flag_value) if flag_value != env_value => {
                return Err(ArgError::new(format!(
                    "argument '{flag}' and environment variable {env_name} disagree"
                )));
            }
            Some(_) => {}
            None => {
                if env_value.is_empty() {
                    return Err(ArgError::new(format!(
                        "environment variable {env_name} is set but empty"
                    )));
                }
                values.insert(flag, env_value.clone());
            }
        }
    }

    if let Some(env_value) = environment.get(PROBE_ARGS_ENV) {
        if env_value.is_empty() {
            return Err(ArgError::new(format!(
                "environment variable {PROBE_ARGS_ENV} is set but empty"
            )));
        }
        let env_args = env_value.lines().map(str::to_owned).collect::<Vec<_>>();
        if !probe_args.is_empty() && probe_args != env_args {
            return Err(ArgError::new(format!(
                "argument '--probe-arg' and environment variable {PROBE_ARGS_ENV} disagree"
            )));
        }
        if probe_args.is_empty() {
            probe_args = env_args;
        }
    }
    build(&values, repository_root, probe_args, environment)
        .map(|spec| Invocation::Run(Box::new(spec)))
}

/// Validates every probe argument before it reaches a process creation.
///
/// A bounded count of printable ASCII values prevents embedded control
/// characters, NUL bytes and unbounded command lines. At least one argument
/// is required so a bare probe binary (for example `curl.exe` with no
/// arguments) can never be launched as the window probe.
///
/// # Errors
///
/// Returns a precise ASCII message for an empty list or an invalid argument.
pub fn validate_probe_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(format!(
            "at least one '--probe-arg' (or {PROBE_ARGS_ENV}) is required"
        ));
    }
    if args.len() > MAX_PROBE_ARGS {
        return Err(format!(
            "at most {MAX_PROBE_ARGS} probe arguments are accepted, got {}",
            args.len()
        ));
    }
    for (index, argument) in args.iter().enumerate() {
        if argument.is_empty() {
            return Err(format!("probe argument {index} is empty"));
        }
        if argument.len() > MAX_PROBE_ARG_BYTES {
            return Err(format!(
                "probe argument {index} must be at most {MAX_PROBE_ARG_BYTES} bytes, got {}",
                argument.len()
            ));
        }
        if !is_ascii_text(argument) {
            return Err(format!(
                "probe argument {index} must be printable ASCII text"
            ));
        }
    }
    Ok(())
}

/// Feature gate for `--mode live`.
///
/// A `live-mode` feature build sets `ADPI_WINDOW_ALLOW_LIVE=1` to exercise
/// the live parse path. Default and packaged builds lack the feature, so this
/// always returns false there: `--mode live` fails closed before hashing,
/// staging, elevation or any CLI call.
fn live_opt_in(environment: &BTreeMap<String, String>) -> bool {
    live_opt_in_available()
        && environment
            .get(LIVE_OPT_IN_ENV)
            .is_some_and(|value| value == "1")
}

fn missing_value(flag: &str) -> String {
    let env = FLAG_ENV
        .iter()
        .find(|(known, _)| *known == flag)
        .map(|(_, env)| *env)
        .unwrap_or("the environment");
    format!("argument '{flag}' requires a value (or set {env})")
}

fn required<'a>(
    values: &'a BTreeMap<&'static str, String>,
    flag: &str,
) -> Result<&'a str, ArgError> {
    values.get(flag).map(String::as_str).ok_or_else(|| {
        let env = FLAG_ENV
            .iter()
            .find(|(known, _)| *known == flag)
            .map(|(_, env)| *env)
            .unwrap_or("the environment");
        ArgError::new(format!("missing required argument '{flag}' (or {env})"))
    })
}

fn build(
    values: &BTreeMap<&'static str, String>,
    repository_root: &Path,
    probe_args: Vec<String>,
    environment: &BTreeMap<String, String>,
) -> Result<WindowSpec, ArgError> {
    let mode = match values
        .get("--mode")
        .map(String::as_str)
        .unwrap_or("preflight")
    {
        "preflight" => Mode::Preflight,
        "live" => Mode::Live,
        "dry-run" => Mode::DryRun,
        other => {
            return Err(ArgError::new(format!(
                "argument '--mode' must be 'preflight', 'live' or 'dry-run', got '{}'",
                sanitize(other)
            )));
        }
    };
    // Both executing modes stay unreachable in a packaging-only build: reject
    // before any side effect with a precise message. Only a live-window build
    // (live-mode feature plus debug assertions) may opt in; the default
    // release binary never honors the variable.
    if mode.is_executing() {
        if !live_opt_in_available() {
            return Err(ArgError::new(LIVE_DISABLED_MESSAGE));
        }
        if !live_opt_in(environment) {
            return Err(ArgError::new(LIVE_OPT_IN_MESSAGE));
        }
    }

    let window_id = required(values, "--window-id")?;
    validate_token("--window-id", window_id, MAX_WINDOW_ID_BYTES, b"-_")?;

    let commit = parse_hex_exact(
        required(values, "--commit")?,
        COMMIT_HEX_LEN / 2,
        "candidate commit",
    )
    .map_err(ArgError::new)?;

    let binary = path_flag(values, "--binary", repository_root)?;
    let binary_sha256 = hash_flag(values, "--binary-sha256")?;
    let windivert_zip = path_flag(values, "--windivert-zip", repository_root)?;
    let windivert_zip_sha256 = hash_flag(values, "--windivert-zip-sha256")?;
    let output_dir = path_flag(values, "--output-dir", repository_root)?;
    let probe = path_flag(values, "--probe", repository_root)?;
    let probe_sha256 = hash_flag(values, "--probe-sha256")?;
    let windivert_verifier = path_flag(values, "--windivert-verifier", repository_root)?;
    let windivert_verifier_root = path_flag(values, "--windivert-verifier-root", repository_root)?;
    let cli = path_flag(values, "--cli", repository_root)?;
    let cli_sha256 = hash_flag(values, "--cli-sha256")?;

    let probe_timeout_ms = bounded_ms(
        values,
        "--probe-timeout-ms",
        MIN_PROBE_TIMEOUT_MS,
        MAX_PROBE_TIMEOUT_MS,
    )?;
    let command_timeout_ms = bounded_ms(
        values,
        "--command-timeout-ms",
        MIN_COMMAND_TIMEOUT_MS,
        MAX_COMMAND_TIMEOUT_MS,
    )?;

    // Optional operator expectation only: the executed window binds the
    // configuration version and filter id observed in the status document.
    let config_version = match values.get("--config-version") {
        Some(text) => {
            if !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ArgError::new(format!(
                    "argument '--config-version' must be a decimal number, got '{}'",
                    sanitize(text)
                )));
            }
            Some(text.parse::<u64>().map_err(|_| {
                ArgError::new(format!(
                    "argument '--config-version' is out of range: '{}'",
                    sanitize(text)
                ))
            })?)
        }
        None => None,
    };

    let filter_id = match values.get("--filter-id") {
        Some(filter_id) => {
            validate_token("--filter-id", filter_id, MAX_FILTER_ID_BYTES, b".:-")?;
            Some(filter_id.clone())
        }
        None => None,
    };

    let nonce = match values.get("--nonce") {
        Some(value) => {
            Some(parse_hex_exact(value, NONCE_HEX_LEN / 2, "nonce").map_err(ArgError::new)?)
        }
        None => None,
    };

    validate_probe_args(&probe_args).map_err(ArgError::new)?;

    Ok(WindowSpec {
        mode,
        window_id: window_id.to_owned(),
        commit,
        binary,
        binary_sha256,
        windivert_zip,
        windivert_zip_sha256,
        output_dir,
        probe,
        probe_sha256,
        probe_args,
        windivert_verifier,
        windivert_verifier_root,
        probe_timeout: Duration::from_millis(probe_timeout_ms),
        cli,
        cli_sha256,
        command_timeout: Duration::from_millis(command_timeout_ms),
        config_version,
        filter_id,
        nonce,
    })
}

fn hash_flag(values: &BTreeMap<&'static str, String>, flag: &str) -> Result<String, ArgError> {
    parse_hex_exact(required(values, flag)?, HASH_HEX_LEN / 2, flag).map_err(ArgError::new)
}

fn bounded_ms(
    values: &BTreeMap<&'static str, String>,
    flag: &str,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ArgError> {
    let text = required(values, flag)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ArgError::new(format!(
            "argument '{flag}' must be a decimal number of milliseconds, got '{}'",
            sanitize(text)
        )));
    }
    let value = text
        .parse::<u64>()
        .map_err(|_| ArgError::new(format!("argument '{flag}' is out of range")))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(ArgError::new(format!(
            "argument '{flag}' must be {minimum}..={maximum} ms, got {value}"
        )));
    }
    Ok(value)
}

fn validate_token(flag: &str, value: &str, maximum: usize, extra: &[u8]) -> Result<(), ArgError> {
    if value.len() > maximum {
        return Err(ArgError::new(format!(
            "argument '{flag}' must be at most {maximum} bytes, got {}",
            value.len()
        )));
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return Err(ArgError::new(format!("argument '{flag}' is empty")));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(ArgError::new(format!(
            "argument '{flag}' must start with an ASCII letter or digit"
        )));
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte)) {
        return Err(ArgError::new(format!(
            "argument '{flag}' contains a character outside [A-Za-z0-9{}]",
            String::from_utf8_lossy(extra)
        )));
    }
    Ok(())
}

fn path_flag(
    values: &BTreeMap<&'static str, String>,
    flag: &str,
    repository_root: &Path,
) -> Result<PathBuf, ArgError> {
    let value = required(values, flag)?;
    if value.contains('\0') {
        return Err(ArgError::new(format!(
            "argument '{flag}' contains a NUL byte"
        )));
    }
    if !is_ascii_text(value) {
        return Err(ArgError::new(format!(
            "argument '{flag}' must be ASCII text, got '{}'",
            sanitize(value)
        )));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(ArgError::new(format!(
            "argument '{flag}' must be an absolute path, got '{}'",
            sanitize(value)
        )));
    }
    ensure_outside_repository(&path, flag, repository_root)?;
    Ok(path)
}

fn ensure_outside_repository(
    path: &Path,
    flag: &str,
    repository_root: &Path,
) -> Result<(), ArgError> {
    let root = fs::canonicalize(repository_root).map_err(|error| {
        ArgError::new(format!(
            "repository root '{}' cannot be resolved: {error}",
            display_path(repository_root)
        ))
    })?;
    let normalized = normalize_path(path, flag)?;
    if is_within(&normalized, &root) {
        return Err(ArgError::new(format!(
            "argument '{flag}' points inside the repository ('{}'); live window paths must be outside it",
            display_path(path)
        )));
    }
    Ok(())
}

/// Resolves a path that may not exist yet through its canonical parent.
fn normalize_path(path: &Path, flag: &str) -> Result<PathBuf, ArgError> {
    match fs::canonicalize(path) {
        Ok(resolved) => Ok(resolved),
        Err(_) => {
            let Some(parent) = path.parent() else {
                return Err(ArgError::new(format!(
                    "argument '{flag}' has no parent directory: '{}'",
                    display_path(path)
                )));
            };
            let Some(name) = path.file_name() else {
                return Err(ArgError::new(format!(
                    "argument '{flag}' must not end with a parent component: '{}'",
                    display_path(path)
                )));
            };
            let parent = fs::canonicalize(parent).map_err(|error| {
                ArgError::new(format!(
                    "argument '{flag}' parent '{}' cannot be resolved: {error}",
                    display_path(parent)
                ))
            })?;
            Ok(parent.join(name))
        }
    }
}

fn is_within(child: &Path, root: &Path) -> bool {
    let child = child
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    let root = root
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    child == root
        || child
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Checks a path immediately before use without resolving it.
///
/// The parse-time check runs once; a junction swap or a device/UNC spelling
/// introduced later must not reach an open, spawn or directory creation. This
/// check rejects non-local namespaces and reparse ancestors for paths that
/// may not exist yet (such as the not-yet-created output directory).
///
/// # Errors
///
/// Returns a precise ASCII message for a non-local or reparse-redirected path.
#[cfg(windows)]
pub fn check_use_path(path: &Path, context: &str) -> Result<(), String> {
    adpi_win::installer_windows::validate_local_filesystem_path(path, context)
        .map_err(|error| sanitize(&error.to_string()))
}

/// Checks a path immediately before use without resolving it.
///
/// Non-Windows fallback: only an absolute path is accepted. Local-drive and
/// reparse enforcement is a Windows invariant; other platforms cannot run the
/// live window.
///
/// # Errors
///
/// Returns a precise ASCII message for a relative path.
#[cfg(not(windows))]
pub fn check_use_path(path: &Path, context: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{context} '{}' must be an absolute path",
            display_path(path)
        ));
    }
    Ok(())
}

/// Validates a path immediately before use and returns its canonical form.
///
/// The caller must use the returned path, not the original: canonicalization
/// resolves exactly what the operating system will open, and the re-check
/// rejects a canonical form that lands in a non-local namespace. Use this
/// right before creating output/staging and before spawning the CLI/probe.
///
/// # Errors
///
/// Returns a precise ASCII message for a non-local, reparse-redirected or
/// unresolvable path.
#[cfg(windows)]
pub fn revalidate_use_path(path: &Path, context: &str) -> Result<PathBuf, String> {
    check_use_path(path, context)?;
    let canonical = fs::canonicalize(path).map_err(|error| {
        format!(
            "{context} '{}' cannot be resolved: {error}",
            display_path(path)
        )
    })?;
    check_use_path(&canonical, context)?;
    Ok(canonical)
}

/// Validates a path immediately before use and returns its canonical form.
///
/// Non-Windows fallback: canonicalizes an absolute path. Local-drive and
/// reparse enforcement is a Windows invariant; other platforms cannot run the
/// live window.
///
/// # Errors
///
/// Returns a precise ASCII message for a relative or unresolvable path.
#[cfg(not(windows))]
pub fn revalidate_use_path(path: &Path, context: &str) -> Result<PathBuf, String> {
    check_use_path(path, context)?;
    fs::canonicalize(path).map_err(|error| {
        format!(
            "{context} '{}' cannot be resolved: {error}",
            display_path(path)
        )
    })
}

/// Walks up from the working directory and the executable directory looking
/// for a `.git` entry.
#[must_use]
pub fn discover_repository_root(working_directory: &Path, executable: &Path) -> Option<PathBuf> {
    let mut starts = vec![working_directory.to_path_buf()];
    if let Some(parent) = executable.parent() {
        starts.push(parent.to_path_buf());
    }
    for start in starts {
        for directory in start.ancestors() {
            if directory.join(".git").exists() {
                return Some(directory.to_path_buf());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{parse, Invocation, Mode, MIN_PROBE_TIMEOUT_MS};

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const HASH_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_path(suffix: &str) -> PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "adpi-window-spec-{}-{unique}-{suffix}",
            std::process::id()
        ))
    }

    fn base_args() -> Vec<String> {
        let temp = temp_path("dir");
        std::fs::create_dir_all(&temp).expect("temporary directory");
        vec![
            "--window-id".to_owned(),
            "window-1".to_owned(),
            "--commit".to_owned(),
            COMMIT.to_owned(),
            "--binary".to_owned(),
            temp.join("adpi-service.exe").display().to_string(),
            "--binary-sha256".to_owned(),
            HASH_A.to_owned(),
            "--windivert-zip".to_owned(),
            temp.join("WinDivert.zip").display().to_string(),
            "--windivert-zip-sha256".to_owned(),
            HASH_B.to_owned(),
            "--output-dir".to_owned(),
            temp.join("out").display().to_string(),
            "--probe".to_owned(),
            temp.join("probe.exe").display().to_string(),
            "--probe-sha256".to_owned(),
            HASH_C.to_owned(),
            "--probe-arg".to_owned(),
            "--proto".to_owned(),
            "--probe-arg".to_owned(),
            "=https".to_owned(),
            "--probe-arg".to_owned(),
            "https://www.gstatic.com/generate_204".to_owned(),
            "--windivert-verifier".to_owned(),
            temp.join("verify-windivert-package.ps1")
                .display()
                .to_string(),
            "--windivert-verifier-root".to_owned(),
            temp.join("verifier-root").display().to_string(),
            "--probe-timeout-ms".to_owned(),
            "5000".to_owned(),
            "--cli".to_owned(),
            temp.join("adpi-cli.exe").display().to_string(),
            "--cli-sha256".to_owned(),
            HASH_D.to_owned(),
            "--command-timeout-ms".to_owned(),
            "30000".to_owned(),
            "--config-version".to_owned(),
            "7".to_owned(),
            "--filter-id".to_owned(),
            "filter-1".to_owned(),
        ]
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    fn parse_ok(args: &[String], env: &BTreeMap<String, String>) -> Invocation {
        parse(args, env, Some(&repo_root())).expect("valid arguments")
    }

    fn expect_error(args: &[String], env: &BTreeMap<String, String>, needle: &str) {
        let error = parse(args, env, Some(&repo_root())).expect_err("must fail");
        assert!(
            error.message().contains(needle),
            "expected {needle:?} in {:?}",
            error.message()
        );
    }

    #[test]
    fn help_needs_no_values() {
        let invocation = parse_ok(&["--help".to_owned()], &BTreeMap::new());
        assert_eq!(invocation, Invocation::Help);
        let invocation = parse_ok(&["-h".to_owned()], &BTreeMap::new());
        assert_eq!(invocation, Invocation::Help);
    }

    #[test]
    fn help_is_only_standalone() {
        let mut args = base_args();
        args.push("--help".to_owned());
        expect_error(&args, &BTreeMap::new(), "unknown argument '--help'");

        let mut args = base_args();
        args.push("-h".to_owned());
        expect_error(&args, &BTreeMap::new(), "positional argument");
    }

    #[test]
    fn full_argument_set_is_accepted() {
        let Invocation::Run(spec) = parse_ok(&base_args(), &BTreeMap::new()) else {
            panic!("expected a window");
        };
        assert_eq!(spec.mode, Mode::Preflight);
        assert_eq!(spec.window_id, "window-1");
        assert_eq!(spec.config_version, Some(7));
        assert_eq!(spec.filter_id.as_deref(), Some("filter-1"));
        assert!(!spec.requires_elevation());
        assert_eq!(spec.probe_timeout.as_millis(), 5000);
        assert_eq!(
            spec.probe_args,
            vec![
                "--proto".to_owned(),
                "=https".to_owned(),
                "https://www.gstatic.com/generate_204".to_owned()
            ]
        );
        assert!(spec.windivert_verifier.is_absolute());
        assert!(spec.windivert_verifier_root.is_absolute());
    }

    #[cfg(not(feature = "live-mode"))]
    #[test]
    fn packaging_build_rejects_live_before_any_side_effect() {
        // No install/start/status/probe/stop/uninstall call can occur: the
        // rejection happens at parse time, before hashing, staging or any
        // side effect, with a precise message.
        let mut args = base_args();
        args.push("--mode".to_owned());
        args.push("live".to_owned());
        expect_error(&args, &BTreeMap::new(), super::LIVE_DISABLED_MESSAGE);
    }

    #[cfg(not(feature = "live-mode"))]
    #[test]
    fn packaging_build_rejects_dry_run_before_any_side_effect() {
        let mut args = base_args();
        args.push("--mode".to_owned());
        args.push("dry-run".to_owned());
        expect_error(&args, &BTreeMap::new(), super::LIVE_DISABLED_MESSAGE);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn live_and_dry_run_opt_in_require_the_live_mode_feature() {
        assert!(super::live_opt_in_available());
        let mut args = base_args();
        args.push("--mode".to_owned());
        args.push("live".to_owned());
        let mut env = BTreeMap::new();
        env.insert(super::LIVE_OPT_IN_ENV.to_owned(), "1".to_owned());
        let Invocation::Run(spec) = parse(&args, &env, Some(&repo_root())).expect("opt-in") else {
            panic!("expected a window");
        };
        assert_eq!(spec.mode, Mode::Live);
        assert!(spec.requires_elevation());
        // base_args still carries the optional expectations; they are
        // accepted but never required, which the live path proves below.
        assert_eq!(spec.config_version, Some(7));
        assert_eq!(spec.filter_id.as_deref(), Some("filter-1"));

        // Both values are optional expectations: a live invocation parses
        // without them and the observed status document supplies the binding.
        let mut args = base_args();
        for flag in ["--config-version", "--filter-id"] {
            let index = args.iter().position(|arg| arg == flag).expect("flag");
            args.remove(index);
            args.remove(index);
        }
        args.push("--mode".to_owned());
        args.push("live".to_owned());
        let Invocation::Run(spec) = parse(&args, &env, Some(&repo_root())).expect("opt-in") else {
            panic!("expected a window");
        };
        assert_eq!(spec.config_version, None);
        assert_eq!(spec.filter_id, None);

        let mut args = base_args();
        args.push("--mode".to_owned());
        args.push("dry-run".to_owned());
        let Invocation::Run(spec) = parse(&args, &env, Some(&repo_root())).expect("opt-in") else {
            panic!("expected a window");
        };
        assert_eq!(spec.mode, Mode::DryRun);
        assert!(spec.is_dry_run());
        assert!(!spec.requires_elevation());

        let mut env = BTreeMap::new();
        env.insert(super::LIVE_OPT_IN_ENV.to_owned(), "yes".to_owned());
        expect_error(&args, &env, super::LIVE_OPT_IN_MESSAGE);
    }

    #[cfg(not(feature = "live-mode"))]
    #[test]
    fn live_is_rejected_without_the_feature() {
        // The default build carries no live entrypoint: even the explicit
        // opt-in variable leaves `--mode live` unreachable, so no hashing,
        // staging, elevation or CLI call can follow.
        assert!(!super::live_opt_in_available());
        let mut args = base_args();
        args.push("--mode".to_owned());
        args.push("live".to_owned());
        let mut env = BTreeMap::new();
        env.insert(super::LIVE_OPT_IN_ENV.to_owned(), "1".to_owned());
        expect_error(&args, &env, super::LIVE_DISABLED_MESSAGE);
    }

    #[test]
    fn missing_repository_root_is_refused() {
        // Without a discoverable checkout no path can be verified outside
        // the repository, so parsing refuses before any other validation.
        let error = parse(&base_args(), &BTreeMap::new(), None).expect_err("no checkout");
        assert!(
            error
                .message()
                .contains("no repository checkout was discovered"),
            "unexpected: {:?}",
            error.message()
        );
    }

    #[test]
    fn live_opt_in_absent_env_is_always_disabled() {
        // Even where the build could honor the opt-in, an absent or wrong
        // variable leaves `--mode live` unreachable: no hashing, staging,
        // elevation or CLI call can follow.
        assert!(!super::live_opt_in(&BTreeMap::new()));
        let mut environment = BTreeMap::new();
        environment.insert(super::LIVE_OPT_IN_ENV.to_owned(), "yes".to_owned());
        assert!(!super::live_opt_in(&environment));
    }

    #[test]
    fn every_required_flag_is_reported() {
        for flag in [
            "--window-id",
            "--commit",
            "--binary",
            "--binary-sha256",
            "--windivert-zip",
            "--windivert-zip-sha256",
            "--output-dir",
            "--probe",
            "--probe-sha256",
            "--probe-arg",
            "--windivert-verifier",
            "--windivert-verifier-root",
            "--probe-timeout-ms",
            "--cli",
            "--cli-sha256",
            "--command-timeout-ms",
        ] {
            let mut args = base_args();
            if flag == "--probe-arg" {
                for _ in 0..3 {
                    let index = args.iter().position(|arg| arg == flag).expect("flag");
                    args.remove(index);
                    args.remove(index);
                }
            } else {
                let index = args.iter().position(|arg| arg == flag).expect("flag");
                args.remove(index);
                args.remove(index);
            }
            expect_error(&args, &BTreeMap::new(), flag);
        }
    }

    #[test]
    fn unknown_and_duplicate_flags_are_rejected() {
        let mut args = base_args();
        args.push("--dangerous".to_owned());
        args.push("yes".to_owned());
        expect_error(&args, &BTreeMap::new(), "unknown argument '--dangerous'");

        let mut args = base_args();
        args.push("--window-id".to_owned());
        args.push("other".to_owned());
        expect_error(&args, &BTreeMap::new(), "more than once");
    }

    #[test]
    fn positional_arguments_are_rejected() {
        let mut args = base_args();
        args.push("leftover".to_owned());
        expect_error(&args, &BTreeMap::new(), "positional argument 'leftover'");
    }

    #[test]
    fn missing_flag_value_is_rejected() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--window-id").unwrap();
        args.remove(index);
        args.remove(index);
        args.push("--window-id".to_owned());
        expect_error(&args, &BTreeMap::new(), "requires a value");
    }

    #[test]
    fn commit_and_hashes_must_be_hexadecimal() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--commit").unwrap();
        args[index + 1] = "z".repeat(40);
        expect_error(&args, &BTreeMap::new(), "non-hexadecimal");

        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--probe-sha256").unwrap();
        args[index + 1] = "a".repeat(63);
        expect_error(&args, &BTreeMap::new(), "exactly 64");
    }

    #[test]
    fn window_and_filter_tokens_are_strict() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--window-id").unwrap();
        args[index + 1] = "window/one".to_owned();
        expect_error(&args, &BTreeMap::new(), "outside [A-Za-z0-9");

        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--window-id").unwrap();
        args[index + 1] = "window.dot".to_owned();
        expect_error(&args, &BTreeMap::new(), "outside [A-Za-z0-9-_]");

        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--filter-id").unwrap();
        args[index + 1] = "..".to_owned();
        expect_error(
            &args,
            &BTreeMap::new(),
            "must start with an ASCII letter or digit",
        );
    }

    #[test]
    fn timeouts_are_bounded() {
        let mut args = base_args();
        let index = args
            .iter()
            .position(|arg| arg == "--probe-timeout-ms")
            .unwrap();
        args[index + 1] = (MIN_PROBE_TIMEOUT_MS - 1).to_string();
        expect_error(&args, &BTreeMap::new(), "100..=600000");

        let mut args = base_args();
        let index = args
            .iter()
            .position(|arg| arg == "--probe-timeout-ms")
            .unwrap();
        args[index + 1] = "soon".to_owned();
        expect_error(&args, &BTreeMap::new(), "decimal number");
    }

    #[test]
    fn relative_paths_and_paths_inside_the_repository_are_rejected() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--probe").unwrap();
        args[index + 1] = "probe.exe".to_owned();
        expect_error(&args, &BTreeMap::new(), "absolute path");

        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--output-dir").unwrap();
        args[index + 1] = repo_root().join("evidence-out").display().to_string();
        expect_error(&args, &BTreeMap::new(), "inside the repository");
    }

    #[test]
    fn non_ascii_paths_are_rejected() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--binary").unwrap();
        args[index + 1] = std::env::temp_dir()
            .join("caf\u{e9}.exe")
            .display()
            .to_string();
        expect_error(&args, &BTreeMap::new(), "must be ASCII");
    }

    #[test]
    fn environment_can_supply_values_and_must_agree() {
        let mut env = BTreeMap::new();
        env.insert("ADPI_WINDOW_ID".to_owned(), "from-env".to_owned());
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--window-id").unwrap();
        args.remove(index);
        args.remove(index);
        let Invocation::Run(spec) = parse_ok(&args, &env) else {
            panic!("expected a window");
        };
        assert_eq!(spec.window_id, "from-env");

        let mut args = base_args();
        let index = args
            .iter()
            .position(|arg| arg == "--config-version")
            .expect("config version");
        args.remove(index);
        args.remove(index);
        let mut env = BTreeMap::new();
        env.insert("ADPI_WINDOW_CONFIG_VERSION".to_owned(), "8".to_owned());
        let Invocation::Run(spec) = parse_ok(&args, &env) else {
            panic!("expected a window");
        };
        assert_eq!(spec.config_version, Some(8));

        let mut env = BTreeMap::new();
        env.insert("ADPI_WINDOW_FILTER_ID".to_owned(), "env-id".to_owned());
        expect_error(&base_args(), &env, "disagree");
    }

    #[test]
    fn probe_arguments_are_validated_and_repeatable() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--probe-arg").unwrap();
        args[index + 1] = "bad\nargument".to_owned();
        expect_error(&args, &BTreeMap::new(), "printable ASCII");

        let mut args = base_args();
        for _ in 0..super::MAX_PROBE_ARGS {
            args.push("--probe-arg".to_owned());
            args.push("extra".to_owned());
        }
        expect_error(&args, &BTreeMap::new(), "at most 16 probe arguments");

        let mut env = BTreeMap::new();
        env.insert(
            super::PROBE_ARGS_ENV.to_owned(),
            "--proto\n=https".to_owned(),
        );
        let mut args = base_args();
        for _ in 0..3 {
            let index = args.iter().position(|arg| arg == "--probe-arg").unwrap();
            args.remove(index);
            args.remove(index);
        }
        let Invocation::Run(spec) = parse_ok(&args, &env) else {
            panic!("expected a window");
        };
        assert_eq!(spec.probe_args, vec!["--proto", "=https"]);

        let mut env = BTreeMap::new();
        env.insert(super::PROBE_ARGS_ENV.to_owned(), "different".to_owned());
        expect_error(&base_args(), &env, "disagree");

        let mut env = BTreeMap::new();
        env.insert(
            super::PROBE_ARGS_ENV.to_owned(),
            "--proto\r\n=https\r\nhttps://www.gstatic.com/generate_204".to_owned(),
        );
        let mut args = base_args();
        for _ in 0..3 {
            let index = args.iter().position(|arg| arg == "--probe-arg").unwrap();
            args.remove(index);
            args.remove(index);
        }
        let Invocation::Run(spec) = parse_ok(&args, &env) else {
            panic!("expected a window");
        };
        assert_eq!(
            spec.probe_args,
            vec!["--proto", "=https", "https://www.gstatic.com/generate_204"]
        );
    }

    #[test]
    fn unknown_window_environment_is_rejected() {
        let mut env = BTreeMap::new();
        env.insert("ADPI_WINDOW_TYPO".to_owned(), "x".to_owned());
        expect_error(&base_args(), &env, "unknown environment variable");
    }

    #[test]
    fn repository_discovery_walks_up() {
        let cwd = repo_root().join("crates/adpi-window/src");
        let exe = cwd.join("target/debug/adpi-window.exe");
        assert_eq!(
            super::discover_repository_root(&cwd, &exe).expect("repository"),
            repo_root()
        );
    }
}
