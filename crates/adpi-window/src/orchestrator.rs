//! Preflight and live window orchestration over narrow ports.
//!
//! [run_preflight] only reads. [run_live] checks elevation, repeats preflight,
//! creates the exclusive staging directory and then runs install / start /
//! probe / stop / uninstall. A failing step never stops cleanup and never
//! publishes final evidence.

use std::fmt;
use std::fs;
use std::path::PathBuf;

use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
use crate::controller::{ControllerIdentity, ControllerSource};
use crate::evidence::{
    install_report_state_allowed, CleanupObservation, CliCommandRecord, Counters, Evidence,
    EvidenceStore, InstallReportSummary, JournalStep, Outcome, RunBinding, RunMode, StagingFactory,
    Transition, EVIDENCE_SCHEMA_VERSION,
};
use crate::hash::FileHasher;
use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::spec::{check_use_path, revalidate_use_path, WindowSpec, LIVE_DISABLED_MESSAGE};
use crate::state::{
    RestoreAction, RestoreOutcome, ServiceObservation, StateReader, StateRestorer, WindivertState,
};
use crate::status::{
    StatusAttempt, StatusSampler, StatusSnapshot, STATUS_SERVICE_NAME, STATUS_STATE_RUNNING,
};
use crate::text::{display_path, is_ascii_text, parse_hex_exact, sanitize, unix_now_ms};
use adpi_config::{validate_bundle, ConfigBundle};

/// Ports used by the orchestrator.
pub struct Ports<'a> {
    /// File hashing.
    pub hasher: &'a dyn FileHasher,
    /// Read-only WinDivert state, start type and image path.
    pub state: &'a dyn StateReader,
    /// Read-only AdaptiveDPI service state for preflight readiness.
    pub adpi_state: &'a dyn StateReader,
    /// Token elevation check.
    pub elevation: &'a dyn ElevationCheck,
    /// WinDivert verifier script and protected root check.
    pub verifier: &'a dyn VerifierCheck,
    /// Prebuilt CLI invocation.
    pub cli: &'a dyn CliRunner,
    /// Probe process execution.
    pub probe: &'a dyn ProbeRunner,
    /// Pipeline status sampler (`adpi-cli status --json`).
    pub status: &'a dyn StatusSampler,
    /// Foreign WinDivert restore after cleanup (start/stop, plus a verified
    /// delete of a window-created service when the baseline is `Absent`).
    pub restore: &'a dyn StateRestorer,
    /// Controller identity resolved before any side effect and bound into
    /// every evidence document.
    pub controller: &'a dyn ControllerSource,
    /// Read-only pre-existing install record and product-root check.
    pub record: &'a dyn InstallRecordCheck,
    /// Clock used for journal timestamps; injected so a clock step is testable.
    pub clock: &'a dyn TimeSource,
    /// Exclusive staging directory.
    pub staging: &'a dyn StagingFactory,
}

/// Clock used for every live-window journal timestamp.
pub trait TimeSource {
    /// Current UTC time in milliseconds since the Unix epoch.
    fn unix_ms(&self) -> u64;
}

/// Production wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct WallClock;

impl TimeSource for WallClock {
    fn unix_ms(&self) -> u64 {
        unix_now_ms()
    }
}

/// Protected-input trust checks for operator-supplied files.
///
/// Production validates the verifier, probe and package with the Task 15
/// ownership/ACL and trust-anchor validators; tests inject accepting or
/// rejecting fakes so no protected files are needed. The extra checks default
/// to accepting so existing test doubles stay narrow, but production always
/// overrides them.
pub trait VerifierCheck {
    /// Validates the verifier script under its protected root.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the pair is missing, untrusted or
    /// otherwise unusable for a real install.
    fn check(&self, script: &std::path::Path, root: &std::path::Path) -> Result<PathBuf, String>;

    /// Validates that the probe lives in an admin-protected location.
    ///
    /// The same ownership/ACL policy as the CLI directory is used: the probe
    /// itself and every ancestor are admin-owned with no operator write ACE.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the probe can be replaced by an
    /// unprivileged process.
    fn check_probe_location(&self, _probe: &std::path::Path) -> Result<PathBuf, String> {
        Ok(_probe.to_path_buf())
    }

    /// Validates the ZIP against the official pinned trust anchor.
    ///
    /// The operator-supplied hash pin is necessary but not sufficient: the
    /// embedded official anchor is the trust root. Both must agree.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the archive differs from the official
    /// anchor.
    fn check_archive_pin(&self, _zip: &std::path::Path) -> Result<(), String> {
        Ok(())
    }
}

/// Production verifier backed by the Task 15 validator.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductionVerifier;

#[cfg(windows)]
impl VerifierCheck for ProductionVerifier {
    fn check(&self, script: &std::path::Path, root: &std::path::Path) -> Result<PathBuf, String> {
        adpi_win::installer_windows::validate_verifier_script(script, root)
            .map_err(|error| sanitize(&error.to_string()))
    }

    fn check_probe_location(&self, probe: &std::path::Path) -> Result<PathBuf, String> {
        // The probe is an executable launched by the elevated window. Treat
        // its own directory as the protected root so the object and all
        // ancestors are checked with the same policy as the CLI directory.
        let parent = probe.parent().ok_or_else(|| {
            "the probe binary has no parent directory; its location cannot be protected".to_owned()
        })?;
        adpi_win::installer_windows::validate_verifier_script(probe, parent)
            .map_err(|error| sanitize(&error.to_string()))
    }

    fn check_archive_pin(&self, zip: &std::path::Path) -> Result<(), String> {
        let anchor = adpi_win::installer_windows::pinned_windivert_trust_anchor()
            .map_err(|error| sanitize(&error.to_string()))?;
        adpi_win::installer_windows::verify_archive_pin(zip, &anchor)
            .map_err(|error| sanitize(&error.to_string()))
    }
}

/// Pre-existing install record check port.
///
/// The read-only proxy for "was something already installed": the CLI
/// install path writes `%ProgramData%\AdaptiveDPI\install.json` only for
/// an install it performed, so a present record means cleanup must not
/// delete it. The WinDivert SCM state cannot answer this: it is name-keyed
/// on the foreign driver and cannot tell a pre-existing AdaptiveDPI install
/// from this window. Production reads the record file without changing
/// anything; tests inject a scripted answer.
pub trait InstallRecordCheck {
    /// Returns true when an install record already exists.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the record cannot be inspected.
    fn is_installed(&self) -> Result<bool, String>;

    /// Reads both product roots without creating or changing anything.
    ///
    /// A root left behind without `install.json` still makes install fail,
    /// so absence of the record alone is not sufficient readiness.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when a root cannot be inspected.
    fn inspect_roots(&self) -> Result<InstallRoots, String>;

    /// Lists residual entries under both product roots without creating or
    /// changing anything.
    ///
    /// The post-cleanup gate reconciles this list with the preserved files
    /// the uninstall report named: a tampered report cannot leave managed
    /// files behind and still pass.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when either root cannot be listed.
    fn residual_entries(&self) -> Result<ResidualEntries, String>;
}

/// Read-only residual entries observed under both product roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResidualEntries {
    /// Entries under `%ProgramFiles%\\AdaptiveDPI`, relative to that root.
    pub install_entries: Vec<String>,
    /// Entries under `%ProgramData%\\AdaptiveDPI`, relative to that root.
    pub data_entries: Vec<String>,
}

/// Read-only view of the two product roots the CLI install uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallRoots {
    /// `%ProgramFiles%\AdaptiveDPI` exists.
    pub install_root_exists: bool,
    /// `%ProgramData%\AdaptiveDPI` exists.
    pub data_root_exists: bool,
}

/// Production install-record check backed by the Task 15 record format.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductionInstallRecord;

#[cfg(windows)]
impl InstallRecordCheck for ProductionInstallRecord {
    fn is_installed(&self) -> Result<bool, String> {
        let program_data = std::env::var_os("ProgramData").ok_or_else(|| {
            "ProgramData is not set; the install record cannot be located".to_owned()
        })?;
        let path = std::path::PathBuf::from(program_data)
            .join(adpi_win::installer::PRODUCT_NAME)
            .join(adpi_win::installer::INSTALL_RECORD_FILE);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(sanitize(&format!(
                "the install record {path} cannot be inspected: {error}",
                path = path.display()
            ))),
            Ok(_) => adpi_win::installer::read_install_record(&path)
                .map(|_| true)
                .map_err(|error| sanitize(&error.to_string())),
        }
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        let base = |name: &str| -> Result<PathBuf, String> {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} is not set; the product root cannot be located"))
        };
        let program_files = base("ProgramFiles")?.join(adpi_win::installer::PRODUCT_NAME);
        let program_data = base("ProgramData")?.join(adpi_win::installer::PRODUCT_NAME);
        let exists = |path: &std::path::Path| -> Result<bool, String> {
            match fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(sanitize(&format!(
                    "the product root {} cannot be inspected: {error}",
                    path.display()
                ))),
            }
        };
        Ok(InstallRoots {
            install_root_exists: exists(&program_files)?,
            data_root_exists: exists(&program_data)?,
        })
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        let base = |name: &str| -> Result<PathBuf, String> {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} is not set; the product root cannot be located"))
        };
        let program_files = base("ProgramFiles")?.join(adpi_win::installer::PRODUCT_NAME);
        let program_data = base("ProgramData")?.join(adpi_win::installer::PRODUCT_NAME);
        Ok(ResidualEntries {
            install_entries: collect_residue_entries(&program_files)?,
            data_entries: collect_residue_entries(&program_data)?,
        })
    }
}

/// Lists residual entries under one product root, read-only.
///
/// Returns relative paths with `\\` separators, files and directories
/// alike so an extra empty directory cannot hide. A missing root yields no
/// entries; any other inspection failure fails closed.
#[cfg(windows)]
fn collect_residue_entries(root: &std::path::Path) -> Result<Vec<String>, String> {
    const MAX_ENTRIES: usize = 1024;
    const MAX_DEPTH: usize = 32;
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(sanitize(&format!(
                "the product root {} cannot be listed: {error}",
                root.display()
            )));
        }
        Ok(metadata) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    || !metadata.is_dir()
                {
                    return Err(sanitize(&format!(
                        "the product root {} is not a directory",
                        root.display()
                    )));
                }
            }
            #[cfg(not(windows))]
            {
                if !metadata.is_dir() {
                    return Err(sanitize(&format!(
                        "the product root {} is not a directory",
                        root.display()
                    )));
                }
            }
        }
    }
    let mut entries: Vec<String> = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err(sanitize(&format!(
                "the product root {} is too deep to list",
                root.display()
            )));
        }
        let read = fs::read_dir(&dir).map_err(|error| {
            sanitize(&format!(
                "the product root {} cannot be listed: {error}",
                root.display()
            ))
        })?;
        for entry in read {
            let entry = entry.map_err(|error| {
                sanitize(&format!(
                    "the product root {} cannot be listed: {error}",
                    root.display()
                ))
            })?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Err(sanitize(&format!(
                    "the product root {} contains an entry with a non-Unicode name",
                    root.display()
                )));
            };
            let relative = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}\\{name}")
            };
            entries.push(relative.clone());
            if entries.len() > MAX_ENTRIES {
                return Err(sanitize(&format!(
                    "the product root {} holds too many entries to reconcile",
                    root.display()
                )));
            }
            let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
                sanitize(&format!(
                    "the product root {} cannot be inspected: {error}",
                    root.display()
                ))
            })?;
            #[cfg(windows)]
            let is_dir = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            };
            #[cfg(not(windows))]
            let is_dir = metadata.is_dir() && !metadata.is_symlink();
            if is_dir {
                stack.push((entry.path(), relative, depth + 1));
            }
        }
    }
    entries.sort();
    Ok(entries)
}

/// Elevation check port.
pub trait ElevationCheck {
    /// Returns true when the process token is elevated.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the token cannot be inspected.
    fn is_elevated(&self) -> Result<bool, String>;
}

/// Configuration files the CLI install copies from its own directory.
///
/// The release package ships these three TOMLs next to the prebuilt
/// binaries, and the install command reads them from the CLI directory;
/// preflight pins them the same way it pins the service binary.
pub const INSTALL_CONFIG_NAMES: [&str; 3] = ["service.toml", "domains.toml", "strategies.toml"];

/// Canonical paths that the install command actually uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPaths {
    /// Canonical directory containing the prebuilt CLI and its package.
    pub cli_dir: PathBuf,
    /// Canonical verifier script handed to the CLI.
    pub verifier: PathBuf,
    /// Canonical service binary the CLI copies on install.
    pub binary: PathBuf,
}

/// Returns true when the canonical child lives strictly under the canonical
/// directory. Both inputs are already canonicalized, so a symlink escape
/// cannot spell its way under the prefix.
fn is_within_dir(child: &std::path::Path, dir: &std::path::Path) -> bool {
    let normalize = |path: &std::path::Path| {
        path.to_string_lossy()
            .to_ascii_lowercase()
            .replace('/', "\\")
    };
    let child = normalize(child);
    let dir = normalize(dir);
    child.len() > dir.len()
        && child.starts_with(dir.as_str())
        && child.as_bytes().get(dir.len()) == Some(&b'\\')
}

/// Compares two local paths without platform-specific case or separator noise.
fn same_local_path(left: &std::path::Path, right: &std::path::Path) -> bool {
    let normalize = |path: &std::path::Path| {
        path.to_string_lossy()
            .to_ascii_lowercase()
            .replace('/', "\\")
    };
    normalize(left) == normalize(right)
}

/// Validates and canonicalizes the install inputs at their point of use.
///
/// The verifier root must be the CLI's own directory and the script must live
/// directly in it. The attested `--binary` must be that same directory's
/// `adpi-service.exe`, because that is the file the CLI install copies; a
/// different source would let evidence bind a hash no install ever used.
///
/// # Errors
///
/// Returns [PreflightError] for an unresolvable path, a foreign verifier root
/// or a mismatched install source.
pub fn validated_install_paths(spec: &WindowSpec) -> Result<InstallPaths, PreflightError> {
    let cli = revalidate_use_path(&spec.cli, "the CLI binary").map_err(PreflightError::Path)?;
    let cli_dir = cli
        .parent()
        .ok_or_else(|| PreflightError::Path("the CLI binary has no parent directory".to_owned()))?
        .to_path_buf();
    let root = revalidate_use_path(
        &spec.windivert_verifier_root,
        "the WinDivert verifier protected root",
    )
    .map_err(PreflightError::Path)?;
    if !same_local_path(&cli_dir, &root) {
        return Err(PreflightError::Verifier(
            "the WinDivert verifier root must be the CLI's own directory".to_owned(),
        ));
    }
    let verifier = revalidate_use_path(&spec.windivert_verifier, "the WinDivert verifier script")
        .map_err(PreflightError::Path)?;
    // The installer accepts the script anywhere below its protected root
    // (for example scripts/verify-windivert-package.ps1), so any location
    // under the CLI directory is accepted here. It must be a regular file:
    // a symlink or junction could otherwise resolve outside the protected
    // tree after this check.
    if !is_within_dir(&verifier, &root) {
        return Err(PreflightError::Verifier(
            "the WinDivert verifier script must live under the CLI directory".to_owned(),
        ));
    }
    match fs::symlink_metadata(&verifier) {
        Ok(metadata) if metadata.is_file() => {}
        _ => {
            return Err(PreflightError::Verifier(
                "the WinDivert verifier script must be a regular file".to_owned(),
            ));
        }
    }
    let binary =
        revalidate_use_path(&spec.binary, "the candidate binary").map_err(PreflightError::Path)?;
    let service_name = binary
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase());
    let same_directory = binary
        .parent()
        .is_some_and(|parent| same_local_path(parent, &cli_dir));
    if !same_directory || service_name.as_deref() != Some("adpi-service.exe") {
        return Err(PreflightError::InstallSource(
            "the attested binary must be <cli_dir>/adpi-service.exe, the file install copies"
                .to_owned(),
        ));
    }
    // The install command copies these three TOMLs from the CLI directory
    // alongside the service binary. Each must be a regular file directly
    // under the canonical CLI directory: `symlink_metadata` does not follow
    // a final-component link, so a symlink or junction leaf is rejected here
    // instead of redirecting the install after this check.
    for name in INSTALL_CONFIG_NAMES {
        let path = cli_dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => {
                return Err(PreflightError::InstallSource(format!(
                    "the install config '{name}' under the CLI directory '{}' must be a regular file",
                    display_path(&cli_dir)
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(PreflightError::InstallSource(format!(
                    "the install config '{name}' is missing under the CLI directory '{}'",
                    display_path(&cli_dir)
                )));
            }
            Err(error) => {
                return Err(PreflightError::InstallSource(format!(
                    "the install config '{name}' under the CLI directory '{}' cannot be inspected: {error}",
                    display_path(&cli_dir)
                )));
            }
        }
    }
    Ok(InstallPaths {
        cli_dir,
        verifier,
        binary,
    })
}

/// Successful preflight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    /// Baseline WinDivert state, start type and image path.
    pub windivert: ServiceObservation,
    /// True when the CLI install record already exists, so an uncertain
    /// (timed-out) install must not uninstall: the service may be
    /// pre-existing and must never be removed by this window.
    pub pre_existing_install: bool,
    /// True when `spec.output_dir` already exists; the window needs a fresh
    /// exclusive staging tree and must never reuse residue.
    pub output_dir_exists: bool,
    /// `%ProgramFiles%\AdaptiveDPI` exists, even without an install record.
    pub install_root_exists: bool,
    /// `%ProgramData%\AdaptiveDPI` exists, even without an install record.
    pub data_root_exists: bool,
    /// Observed state of the AdaptiveDPI service; a pre-window service means
    /// this window cannot own a clean install.
    pub adpi_service: WindivertState,
    /// True when the process token is elevated (read-only
    /// `CheckTokenMembership`). Reported explicitly and never folded into
    /// `ready`, so preflight stays usable from a non-elevated shell: the 07:00
    /// window runs preflight only, and `live` refuses a non-elevated token
    /// separately before any side effect.
    pub elevated: bool,
    /// True when every read-only readiness condition holds.
    pub ready: bool,
    /// Precise, semicolon-separated reasons when `ready` is false.
    pub not_ready_reason: Option<String>,
    /// Observation time, Unix milliseconds.
    pub observed_unix_ms: u64,
}

/// Preflight failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreflightError {
    /// A file could not be read or hashed.
    Hash {
        /// Value label.
        label: &'static str,
        /// ASCII message.
        message: String,
    },
    /// A file hash differs from the pin.
    Mismatch {
        /// Value label.
        label: &'static str,
        /// Pinned hash.
        expected: String,
        /// Observed hash.
        actual: String,
    },
    /// A path failed point-of-use containment before any side effect.
    Path(String),
    /// The verifier script/root pair is missing or untrusted; a real install
    /// would fail after elevation, so the window blocks here instead.
    Verifier(String),
    /// The WinDivert state could not be observed.
    State(String),
    /// The install record could not be inspected.
    Record(String),
    /// The process token elevation could not be inspected.
    Elevation(String),
    /// The attested binary is not the source the CLI install copies.
    InstallSource(String),
    /// The probe can be swapped by an unprivileged process.
    ProbeLocation(String),
    /// The ZIP does not match the official pinned trust anchor.
    TrustAnchor(String),
    /// Every read succeeded but the machine is not ready for a window.
    NotReady(String),
}

impl fmt::Display for PreflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash { label, message } => write!(formatter, "{label}: {message}"),
            Self::Mismatch {
                label,
                expected,
                actual,
            } => write!(
                formatter,
                "{label} hash mismatch: expected {expected}, got {actual}"
            ),
            Self::Path(message) => write!(formatter, "{message}"),
            Self::Verifier(message) => write!(formatter, "{message}"),
            Self::State(message) => write!(formatter, "WinDivert state: {message}"),
            Self::Record(message) => write!(formatter, "install record: {message}"),
            Self::Elevation(message) => write!(formatter, "elevation: {message}"),
            Self::InstallSource(message) => write!(formatter, "{message}"),
            Self::ProbeLocation(message) => write!(formatter, "probe location: {message}"),
            Self::TrustAnchor(message) => write!(formatter, "official trust anchor: {message}"),
            Self::NotReady(message) => write!(formatter, "not ready: {message}"),
        }
    }
}

impl std::error::Error for PreflightError {}

/// Live setup failure. A window that starts and then fails is reported through
/// [LiveOutcome] with [Outcome::Fail], not through this error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveError {
    /// `live` was requested without an elevated token.
    ElevationRequired,
    /// The elevation probe failed.
    Elevation(String),
    /// Preflight rejected the window.
    Preflight(PreflightError),
    /// The staging directory could not be created.
    Staging(String),
    /// Evidence could not be written or published.
    Evidence(String),
    /// Live mode is not available in this build.
    LiveDisabled(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ElevationRequired => formatter.write_str("live mode requires an elevated token"),
            Self::Elevation(message) => write!(formatter, "elevation check failed: {message}"),
            Self::Preflight(error) => write!(formatter, "{error}"),
            Self::Staging(message) => write!(formatter, "staging: {message}"),
            Self::Evidence(message) => write!(formatter, "evidence: {message}"),
            Self::LiveDisabled(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for LiveError {}

impl LiveError {
    /// True when preflight ran but the machine is not ready for a window.
    ///
    /// The CLI maps this to exit 6 (`not ready`), distinct from exit 3 for
    /// preflight read/hash/path failures.
    #[must_use]
    pub const fn is_not_ready(&self) -> bool {
        matches!(self, Self::Preflight(PreflightError::NotReady(_)))
    }
}

/// Result of one completed live window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveOutcome {
    /// Written evidence.
    pub evidence: Evidence,
    /// Exclusive staging directory.
    pub staging_dir: PathBuf,
    /// Always present pending path.
    pub pending_path: PathBuf,
    /// Published artifact path, present only for a pass after successful
    /// cleanup: the final file for a live window, the dry-run file for a
    /// rehearsal.
    pub final_path: Option<PathBuf>,
}

/// Verifies hashes and reads the baseline state without changing anything.
///
/// Readiness needs a fresh output directory, no pre-existing install record,
/// neither product root left behind (with or without `install.json`) and no
/// AdaptiveDPI service; a foreign WinDivert driver is allowed because its
/// state is journaled and restored. The process token elevation is read
/// through the elevation port and reported in the document, but it is never
/// folded into `ready`: preflight must stay usable from a non-elevated shell
/// (the 07:00 window runs preflight only), while `run_live` refuses a
/// non-elevated token separately before any side effect. Every condition is
/// reported in the document rather than hidden behind a bare success exit.
///
/// # Errors
///
/// Returns [PreflightError] for an unreadable or mismatched file, an
/// unreadable service state, an unreadable elevation probe or an output
/// directory that cannot be inspected.
pub fn run_preflight(
    spec: &WindowSpec,
    hasher: &dyn FileHasher,
    state: &dyn StateReader,
    adpi_state: &dyn StateReader,
    elevation: &dyn ElevationCheck,
    verifier: &dyn VerifierCheck,
    record: &dyn InstallRecordCheck,
) -> Result<PreflightReport, PreflightError> {
    let install_paths = validated_install_paths(spec)?;
    // Existence is not validity: the same three documents the CLI install
    // copies are parsed and validated here, so a broken config cannot pass
    // preflight and fail only after elevation and a service install.
    let bundle = ConfigBundle::load(&install_paths.cli_dir).map_err(|error| {
        PreflightError::InstallSource(format!(
            "the install configs under '{}' cannot be loaded: {}",
            display_path(&install_paths.cli_dir),
            sanitize(&error.to_string())
        ))
    })?;
    validate_bundle(&bundle).map_err(|error| {
        PreflightError::InstallSource(format!(
            "the install configs under '{}' are invalid: {}",
            display_path(&install_paths.cli_dir),
            sanitize(&error.to_string())
        ))
    })?;
    // Point-of-use output checks mirror what the live staging creation
    // enforces: a UNC/device/junction spelling or a missing parent must fail
    // here, before any hash or state read, instead of deep in the window.
    check_use_path(&spec.output_dir, "the window output directory")
        .map_err(PreflightError::Path)?;
    let parent = spec.output_dir.parent().ok_or_else(|| {
        PreflightError::Path("the window output directory has no parent directory".to_owned())
    })?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(PreflightError::Path(format!(
                "the window output directory parent '{}' is not a directory",
                display_path(parent)
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(PreflightError::Path(format!(
                "the window output directory parent '{}' does not exist",
                display_path(parent)
            )));
        }
        Err(error) => {
            return Err(PreflightError::Path(format!(
                "the window output directory parent '{}' cannot be inspected: {error}",
                display_path(parent)
            )));
        }
    }
    for (label, path) in [
        ("WinDivert ZIP", spec.windivert_zip.as_path()),
        ("probe binary", spec.probe.as_path()),
    ] {
        revalidate_use_path(path, label).map_err(PreflightError::Path)?;
    }
    verify_hash(
        hasher,
        &spec.binary,
        &spec.binary_sha256,
        "candidate binary",
    )?;
    verify_hash(
        hasher,
        &spec.windivert_zip,
        &spec.windivert_zip_sha256,
        "WinDivert ZIP",
    )?;
    verify_hash(hasher, &spec.probe, &spec.probe_sha256, "probe binary")?;
    verify_hash(hasher, &spec.cli, &spec.cli_sha256, "CLI binary")?;
    verifier
        .check(&install_paths.verifier, &install_paths.cli_dir)
        .map_err(PreflightError::Verifier)?;
    // The operator hash pin alone cannot establish that this is the official
    // package: compare the ZIP with the embedded trust anchor as well.
    verifier
        .check_archive_pin(&spec.windivert_zip)
        .map_err(PreflightError::TrustAnchor)?;
    // The probe is spawned by the elevated window. A same-user unprivileged
    // process must not be able to replace it between preflight and use.
    verifier
        .check_probe_location(&spec.probe)
        .map_err(PreflightError::ProbeLocation)?;
    let windivert = state
        .read()
        .map_err(|message| PreflightError::State(sanitize(&message)))?;
    let adpi_service = adpi_state
        .read()
        .map_err(|message| PreflightError::State(sanitize(&message)))?
        .state;
    let pre_existing_install = record
        .is_installed()
        .map_err(|message| PreflightError::Record(sanitize(&message)))?;
    let InstallRoots {
        install_root_exists,
        data_root_exists,
    } = record
        .inspect_roots()
        .map_err(|message| PreflightError::Record(sanitize(&message)))?;
    let output_dir_exists = match fs::symlink_metadata(&spec.output_dir) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(PreflightError::Path(format!(
                "the window output directory '{}' cannot be inspected: {error}",
                display_path(&spec.output_dir)
            )))
        }
    };
    // Read-only elevation probe: reported, never required. A failing probe
    // (not a non-elevated token) blocks preflight, because the document
    // could not observe a readiness input.
    let elevated = elevation
        .is_elevated()
        .map_err(|message| PreflightError::Elevation(sanitize(&message)))?;
    let mut reasons = Vec::new();
    if output_dir_exists {
        reasons.push(format!(
            "output directory '{}' already exists",
            display_path(&spec.output_dir)
        ));
    }
    if pre_existing_install {
        reasons.push("AdaptiveDPI install record already exists".to_owned());
    }
    if install_root_exists {
        reasons.push(
            "AdaptiveDPI install root '%ProgramFiles%\\AdaptiveDPI' already exists".to_owned(),
        );
    }
    if data_root_exists {
        reasons
            .push("AdaptiveDPI data root '%ProgramData%\\AdaptiveDPI' already exists".to_owned());
    }
    if adpi_service != WindivertState::Absent {
        reasons.push(format!(
            "AdaptiveDPI service is '{}'; expected absent",
            adpi_service
        ));
    }
    let ready = reasons.is_empty();
    Ok(PreflightReport {
        windivert,
        pre_existing_install,
        output_dir_exists,
        install_root_exists,
        data_root_exists,
        adpi_service,
        elevated,
        ready,
        not_ready_reason: if ready {
            None
        } else {
            Some(reasons.join("; "))
        },
        observed_unix_ms: unix_now_ms(),
    })
}

/// Machine-readable preflight document printed by the CLI.
///
/// The document is the contract for the 07:00 window: it carries every
/// readiness input, the `ready` flag, a precise reason when not ready, and
/// the read-only `elevated` flag, so an operator never has to infer readiness
/// from exit status alone. `elevated` is informational for preflight (live
/// enforces elevation separately); only `ready` drives the exit code.
#[must_use]
pub fn preflight_document(spec: &WindowSpec, report: &PreflightReport) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "mode": "preflight",
        "window_id": spec.window_id,
        "commit": spec.commit,
        "windivert": report.windivert.state.as_str(),
        "windivert_start_type": report.windivert.start_type.as_str(),
        "windivert_raw_start_type": report.windivert.raw_start_type,
        "windivert_image_path": report.windivert.image_path.as_deref(),
        "adpi_service": report.adpi_service.as_str(),
        "pre_existing_install": report.pre_existing_install,
        "output_dir_exists": report.output_dir_exists,
        "install_root_exists": report.install_root_exists,
        "data_root_exists": report.data_root_exists,
        "elevated": report.elevated,
        "ready": report.ready,
        "not_ready_reason": report.not_ready_reason,
        "observed_unix_ms": report.observed_unix_ms,
        "binary_sha256": spec.binary_sha256,
        "windivert_zip_sha256": spec.windivert_zip_sha256,
        "probe_sha256": spec.probe_sha256,
        "cli_sha256": spec.cli_sha256,
        "transitions": [{
            "step": "pre_window",
            "windivert": report.windivert.state.as_str(),
            "start_type": report.windivert.start_type.as_str(),
            "image_path": report.windivert.image_path.as_deref(),
            "unix_ms": report.observed_unix_ms,
        }],
    })
}

fn verify_hash(
    hasher: &dyn FileHasher,
    path: &std::path::Path,
    expected: &str,
    label: &'static str,
) -> Result<(), PreflightError> {
    let actual = hasher
        .sha256_file(path)
        .map_err(|message| PreflightError::Hash {
            label,
            message: sanitize(&message),
        })?;
    if actual != expected {
        return Err(PreflightError::Mismatch {
            label,
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Runs one live window.
///
/// # Errors
///
/// Returns [LiveError] when elevation is missing, preflight fails, or the
/// staging/evidence files cannot be created. Failures after staging starts are
/// captured in evidence and returned as [Outcome::Fail].
pub fn run_live(
    spec: &WindowSpec,
    ports: &Ports<'_>,
    nonce: &str,
) -> Result<LiveOutcome, LiveError> {
    if spec.mode != crate::spec::Mode::Live {
        return Err(LiveError::LiveDisabled(
            "run_live requires --mode live".to_owned(),
        ));
    }
    run_live_impl(spec, ports, nonce, true, false)
}

/// Rehearses the complete live sequence against in-process fakes.
///
/// Dry-run uses the same staging, journal, status parsing, probe containment
/// and evidence validation as `run_live`, but skips hashing, elevation, the
/// SCM state reader and the real CLI: the injected ports answer instead. It is
/// a test-only mode of a live-window build and never touches a driver.
///
/// # Errors
///
/// Returns [LiveError] for a non-dry-run spec, a disabled build or unwritable
/// staging/evidence.
#[cfg(feature = "live-mode")]
pub fn run_dry_run(
    spec: &WindowSpec,
    ports: &Ports<'_>,
    nonce: &str,
) -> Result<LiveOutcome, LiveError> {
    if !spec.is_dry_run() {
        return Err(LiveError::LiveDisabled(
            "run_dry_run requires --mode dry-run".to_owned(),
        ));
    }
    run_live_impl(spec, ports, nonce, false, true)
}

/// Internal entry for failure-injection tests that deliberately simulate a
/// pre-existing install or an already-used output directory. Readiness is a
/// precondition of the public entrypoint; the transition machinery itself is
/// still exercised here with fakes.
#[cfg(test)]
#[cfg(feature = "live-mode")]
pub(crate) fn run_live_for_test(
    spec: &WindowSpec,
    ports: &Ports<'_>,
    nonce: &str,
) -> Result<LiveOutcome, LiveError> {
    run_live_impl(spec, ports, nonce, false, false)
}

fn run_live_impl(
    spec: &WindowSpec,
    ports: &Ports<'_>,
    nonce: &str,
    require_ready: bool,
    dry_run: bool,
) -> Result<LiveOutcome, LiveError> {
    if !crate::spec::live_opt_in_available() {
        return Err(LiveError::LiveDisabled(LIVE_DISABLED_MESSAGE.to_owned()));
    }
    parse_hex_exact(nonce, 16, "nonce").map_err(LiveError::Evidence)?;
    // A rehearsal runs the same sequence but publishes a distinct dry-run
    // artifact; only a live window can publish final evidence.
    let mode = if dry_run {
        RunMode::DryRun
    } else {
        RunMode::Live
    };

    // Dry-run never asks for elevation, hashes a real input or reads the SCM:
    // the injected ports carry the rehearsal. The live path keeps every check.
    let preflight = if dry_run {
        dry_run_preflight(ports.clock)
    } else {
        let elevated = ports
            .elevation
            .is_elevated()
            .map_err(|message| LiveError::Elevation(sanitize(&message)))?;
        if !elevated {
            return Err(LiveError::ElevationRequired);
        }
        run_preflight(
            spec,
            ports.hasher,
            ports.state,
            ports.adpi_state,
            ports.elevation,
            ports.verifier,
            ports.record,
        )
        .map_err(LiveError::Preflight)?
    };
    if require_ready && !preflight.ready {
        return Err(LiveError::Preflight(PreflightError::NotReady(
            preflight.not_ready_reason.clone().unwrap_or_default(),
        )));
    }
    // The controller names itself before anything is staged: the executable
    // hash must match the staged manifest and the manifest commit plus the
    // staged package hashes must equal the attested flags. A mismatch fails
    // closed with no side effect and no residue. The manifest digest bound
    // into evidence covers the whole file, so it binds the package hashes.
    let controller = ports.controller.identity().map_err(LiveError::Evidence)?;
    if controller.manifest_commit != spec.commit {
        return Err(LiveError::Evidence(format!(
            "controller manifest commit '{}' does not match the reviewed commit '{}'",
            sanitize(&controller.manifest_commit),
            sanitize(&spec.commit)
        )));
    }
    if !controller
        .manifest_cli_sha256
        .eq_ignore_ascii_case(&spec.cli_sha256)
    {
        return Err(LiveError::Evidence(
            "controller manifest cli_sha256 does not match --cli-sha256; refusing to install an unattested CLI"
                .to_owned(),
        ));
    }
    if !controller
        .manifest_binary_sha256
        .eq_ignore_ascii_case(&spec.binary_sha256)
    {
        return Err(LiveError::Evidence(
            "controller manifest binary_sha256 does not match --binary-sha256; refusing to install an unattested service binary"
                .to_owned(),
        ));
    }
    // Read-only install-record proxy: only a missing record means no
    // installation existed before the window, so an uncertain (timed-out)
    // install may roll back. A present record may be pre-existing and must
    // never be removed by this window's cleanup. The WinDivert SCM state
    // cannot answer this: it is name-keyed on the foreign driver.
    let pre_existing_install = preflight.pre_existing_install;

    let store = EvidenceStore::open(&spec.output_dir, &spec.window_id, nonce, ports.staging)
        .map_err(|error| LiveError::Staging(error.to_string()))?;

    let started_unix_ms = ports.clock.unix_ms().max(preflight.observed_unix_ms);
    let mut transitions = vec![Transition::from_observation(
        JournalStep::PreWindow,
        &preflight.windivert,
        preflight.observed_unix_ms,
    )];
    let mut counters = Counters::default();
    let mut commands: Vec<CliCommandRecord> = Vec::new();
    let mut failure: Option<String> = None;
    let mut install_report: Option<InstallReportSummary> = None;
    let mut install_applied = false;
    let mut install_uncertain = false;
    let mut started_service = false;
    let mut start_timed_out = false;
    let mut status_before: Option<StatusSnapshot> = None;
    let mut status_after: Option<StatusSnapshot> = None;
    // Observed values, bound into evidence instead of operator inputs. Both
    // stay absent until a status sample is accepted: an operator expectation
    // is a gate, never a substitute observation.
    let mut observed_config_version: Option<u64> = None;
    let mut observed_filter_id: Option<String> = None;
    let mut restore_record: Option<RestoreOutcome> = None;
    let mut preserved_files: Vec<String> = Vec::new();
    let mut cleanup: Option<CleanupObservation> = None;
    // No pre-side-effect baseline block here: a clean machine (Absent baseline)
    // is a normal live path. Install must leave the driver untouched (checked at
    // after install); service start is what loads it, so after start requires
    // Running SCM state for every baseline. The evidence gate applies the same
    // rule: status samples prove the pipeline, not the driver-load transition.
    // A later checkpoint write is diagnostics, not a lifecycle step: it must
    // never stop stop/uninstall/restore. Errors are collected and folded into
    // the failure text so a checkpoint problem cannot publish a pass. The
    // first checkpoint is the exception: without a journal on disk the
    // window must not proceed to any hash re-check, CLI call or transition.
    let mut checkpoint_errors: Vec<String> = Vec::new();

    // The first pending document is on disk before any hash re-check, CLI
    // call or state transition, created exclusively with `create_new` so a
    // reused staging tree fails instead of silently overwriting evidence;
    // every later checkpoint rewrites it.
    macro_rules! progress {
        ($label:expr) => {{
            if let Err(error) = write_progress(
                &store,
                spec,
                nonce,
                mode,
                started_unix_ms,
                ports.clock,
                $label,
                &failure,
                &counters,
                &install_report,
                &status_before,
                &status_after,
                &commands,
                &transitions,
                observed_config_version,
                &observed_filter_id,
                &restore_record,
                &cleanup,
                &controller,
                false,
            ) {
                checkpoint_errors.push(format!("checkpoint '{}': {error}", $label));
            }
        }};
    }
    if let Err(error) = write_progress(
        &store,
        spec,
        nonce,
        mode,
        started_unix_ms,
        ports.clock,
        "before the first side effect",
        &failure,
        &counters,
        &install_report,
        &status_before,
        &status_after,
        &commands,
        &transitions,
        observed_config_version,
        &observed_filter_id,
        &restore_record,
        &cleanup,
        &controller,
        true,
    ) {
        // Fatal: a window with an unwritable journal must not install, start
        // or probe. Later checkpoints stay non-fatal so cleanup always runs.
        return Err(LiveError::Evidence(format!("initial checkpoint: {error}")));
    }

    // Re-hash every static input immediately before its first use: preflight
    // hashes prove the pins, but a swap between preflight and use must fail
    // closed before any side effect. The probe is different: it is used only
    // after start and the status poll, so its pin is re-checked immediately
    // before the spawn below, not here.
    //
    // Residual TOCTOU: these hashes bind bytes at hash time. The CLI,
    // binary and probe must live in admin-protected locations checked in
    // preflight, so an unprivileged same-user swap of an executable is
    // blocked. The ZIP is different: it stays in a user directory, so on
    // disk it is protected only by the pinned hash plus the official trust
    // anchor (both checked in preflight and re-hashed here); its integrity
    // is re-verified by the Task 8 verifier at install time. A privileged
    // swap in the milliseconds between a re-hash and the subsequent
    // open/spawn is still not re-detected; no filesystem check can close that
    // window, so it stays a documented residual risk.
    if !dry_run {
        if let Err(error) = verify_hash(ports.hasher, &spec.cli, &spec.cli_sha256, "CLI binary") {
            set_failure(&mut failure, format!("pre-use hash check failed: {error}"));
        }
        if failure.is_none() {
            if let Err(error) = verify_hash(
                ports.hasher,
                &spec.binary,
                &spec.binary_sha256,
                "candidate binary",
            ) {
                set_failure(&mut failure, format!("pre-use hash check failed: {error}"));
            }
        }
        if failure.is_none() {
            if let Err(error) = verify_hash(
                ports.hasher,
                &spec.windivert_zip,
                &spec.windivert_zip_sha256,
                "WinDivert ZIP",
            ) {
                set_failure(&mut failure, format!("pre-use hash check failed: {error}"));
            }
        }
    }

    if failure.is_none() {
        match run_cli(
            ports.cli,
            CliStep::Install,
            spec.command_timeout,
            &mut counters,
            &mut commands,
        ) {
            Ok(outcome) => match classify_install(&outcome.stdout, &outcome.stderr) {
                InstallStatus::Applied(report) => {
                    install_applied = true;
                    install_report = Some(report);
                }
                InstallStatus::AppliedUnparsable(message) => {
                    // CLI exit 0 means the install path ran, so rollback still
                    // applies; the missing report is recorded separately.
                    install_applied = true;
                    set_failure(&mut failure, format!("install report failed: {message}"));
                }
                InstallStatus::AlreadyInstalled => set_failure(
                    &mut failure,
                    "install reported already_installed; a pre-existing installation blocks this window",
                ),
            },
            Err(step) => {
                if is_already_installed(&step.stdout, &step.stderr) {
                    set_failure(
                        &mut failure,
                        "install reported already_installed; a pre-existing installation blocks this window",
                    );
                } else {
                    // Only a missing install record allows rollback of an
                    // uncertain install; a present record may be pre-existing,
                    // and a timeout must not delete it.
                    install_uncertain = step.timed_out && !pre_existing_install;
                    if step.timed_out && pre_existing_install {
                        set_failure(
                            &mut failure,
                            "install timed out and the install record shows a pre-existing installation; uninstall is skipped, inspect residue manually",
                        );
                    } else {
                        set_failure(&mut failure, format!("install failed: {}", step.message));
                    }
                }
            }
        }
    }
    if install_applied && failure.is_none() {
        let observed = read_state(
            ports.state,
            JournalStep::AfterInstall,
            "after install",
            false,
            last_ms(&transitions),
            ports.clock,
            &mut transitions,
            &mut failure,
        );
        if let Some(observed) = observed {
            // The install never changes the WinDivert service: state, start
            // type and image path must all match the pre-window journal.
            // Running is required only at after_start, once the attached
            // status document proves this window's pipeline.
            if observed.state != preflight.windivert.state
                || !observed.config_matches(&preflight.windivert)
            {
                set_failure(
                    &mut failure,
                    format!(
                        "after install WinDivert observation is '{}' ({} / '{}'); expected unchanged pre-window baseline ('{}')",
                        observed.state,
                        observed.start_type,
                        observed.image_path.as_deref().unwrap_or("absent"),
                        preflight.windivert.state
                    ),
                );
            }
        }
    }
    progress!("after install");

    if install_applied && failure.is_none() {
        match run_cli(
            ports.cli,
            CliStep::Start,
            spec.command_timeout,
            &mut counters,
            &mut commands,
        ) {
            Ok(outcome) => {
                // The service may be running even when its report is wrong,
                // so cleanup is still required: mark it started first.
                started_service = true;
                if let Err(message) =
                    verify_state_document(&outcome.stdout, CliStep::Start, "running")
                {
                    set_failure(&mut failure, format!("start report failed: {message}"));
                }
            }
            Err(step) => {
                start_timed_out = step.timed_out;
                set_failure(&mut failure, format!("start failed: {}", step.message));
            }
        }
        if started_service {
            read_state(
                ports.state,
                JournalStep::AfterStart,
                "after start",
                true,
                last_ms(&transitions),
                ports.clock,
                &mut transitions,
                &mut failure,
            );
        }
    }
    progress!("after start");

    if started_service && failure.is_none() {
        // Every status invocation is journaled as a repeatable `status`
        // command with its attempts, exit code, wall time and captured
        // streams; polling stays visible in evidence instead of bypassing
        // the command journal.
        let mut status_attempts = Vec::new();
        match ports
            .status
            .poll_until_attached(spec.command_timeout, &mut status_attempts)
        {
            Ok(poll) => {
                record_status_attempts(&mut commands, &mut counters, status_attempts, true);
                match verify_status_sample(&poll.document, spec, "status before probe") {
                    None => {
                        observed_config_version = Some(poll.document.config_version);
                        observed_filter_id = poll.document.filter_id.clone();
                        status_before = Some(poll.document);
                    }
                    Some(message) => set_failure(&mut failure, message),
                }
            }
            Err(message) => {
                record_status_attempts(&mut commands, &mut counters, status_attempts, false);
                set_failure(
                    &mut failure,
                    format!("status polling failed: {}", sanitize(&message)),
                );
            }
        }
    }
    progress!("after status before probe");
    // The status poll can take the whole command timeout. Hashing the probe
    // at the top of the window would leave that long gap for a swap, so the
    // pin is checked again here, immediately before the spawn consumes it.
    if started_service && failure.is_none() && !dry_run {
        if let Err(error) = verify_hash(
            ports.hasher,
            &spec.probe,
            &spec.probe_sha256,
            "probe binary",
        ) {
            set_failure(&mut failure, format!("pre-use hash check failed: {error}"));
        }
    }
    if started_service && failure.is_none() {
        match ports.probe.run(&ProbeRequest {
            program: spec.probe.clone(),
            args: spec.probe_args.clone(),
            timeout: spec.probe_timeout,
        }) {
            Ok(report) => {
                counters.apply(&report);
                if let Some(message) = probe_failure(&report) {
                    set_failure(&mut failure, message);
                }
            }
            Err(message) => {
                set_failure(
                    &mut failure,
                    format!("probe failed: {}", sanitize(&message)),
                );
            }
        }
    }
    progress!("after probe");
    if started_service && failure.is_none() {
        let mut status_attempts = Vec::new();
        match ports.status.sample_once(&mut status_attempts) {
            Ok(document) => {
                record_status_attempts(&mut commands, &mut counters, status_attempts, true);
                match verify_status_sample(&document, spec, "status after probe") {
                    None => {
                        if let Some(expected) = observed_config_version {
                            if document.config_version != expected {
                                set_failure(
                                    &mut failure,
                                    format!(
                                        "status after probe reports config version {} but the accepted before sample reported {}",
                                        document.config_version, expected
                                    ),
                                );
                            }
                        }
                        if document.filter_id != observed_filter_id {
                            set_failure(
                                &mut failure,
                                "status after probe reports a different filter id than the accepted before sample"
                                    .to_owned(),
                            );
                        }
                        status_after = Some(document);
                    }
                    Some(message) => set_failure(&mut failure, message),
                }
            }
            Err(message) => {
                record_status_attempts(&mut commands, &mut counters, status_attempts, false);
                set_failure(
                    &mut failure,
                    format!("status after probe failed: {}", sanitize(&message)),
                );
            }
        }
    }
    progress!("after status after probe");

    let stop_attempted = started_service || start_timed_out;
    if stop_attempted {
        match run_cli(
            ports.cli,
            CliStep::Stop,
            spec.command_timeout,
            &mut counters,
            &mut commands,
        ) {
            Ok(outcome) => {
                if let Err(message) =
                    verify_state_document(&outcome.stdout, CliStep::Stop, "stopped")
                {
                    set_failure(&mut failure, format!("stop report failed: {message}"));
                }
            }
            Err(step) => set_failure(&mut failure, format!("stop failed: {}", step.message)),
        }
        // An after_stop transition is only an observation of a stop that
        // actually ran. A window that never reached start has no stop to
        // journal, so it must not invent a post-stop driver state.
        read_state(
            ports.state,
            JournalStep::AfterStop,
            "after stop",
            false,
            last_ms(&transitions),
            ports.clock,
            &mut transitions,
            &mut failure,
        );
    }
    progress!("after stop");

    // The WinDivert driver must be unloaded before uninstall deletes its SYS.
    // Restoring the pre-window state first stops and, for an Absent baseline,
    // deletes the window-created service; the post-cleanup restore below then
    // observes the journaled state. A refused or failed unload is folded into
    // the failure so a later no-op observation cannot mask it. A window that
    // never installed or started the service cannot have loaded the driver, so
    // it must not touch the service state at all.
    if install_applied || install_uncertain || started_service {
        match ports.restore.restore(&preflight.windivert) {
            Ok(outcome) => {
                if !matches!(outcome.action, RestoreAction::None) {
                    let mut record = outcome;
                    record.error = record.error.as_deref().map(sanitize);
                    // A restorer may report Failed (or carry an error) while the
                    // observation happens to equal the baseline; that still is not
                    // a clean restore and must fail the window here, not later in
                    // evidence validation.
                    let failed_action = matches!(
                        record.action,
                        RestoreAction::Refused | RestoreAction::Failed
                    );
                    if failed_action
                        || record.error.is_some()
                        || !record.matches_baseline(&preflight.windivert)
                    {
                        let explanation = record
                            .error
                            .as_deref()
                            .unwrap_or("restore did not reach the journaled state")
                            .to_owned();
                        set_failure(
                        &mut failure,
                        format!(
                            "WinDivert cleanup restore action '{}' did not return the journaled observation ({}); {}; journal: {}; the driver may still be loaded",
                            record.action.as_str(),
                            describe_observation(&record.after),
                            explanation,
                            journal_summary(&transitions)
                        ),
                    );
                    }
                    // Keep the mutation the cleanup made: the post-uninstall
                    // restore that observes the baseline must not erase it.
                    restore_record = Some(record);
                }
            }
            Err(message) => {
                set_failure(
                &mut failure,
                format!(
                    "WinDivert cleanup restore failed: {}; journal: {}; the driver may still be loaded",
                    sanitize(&message),
                    journal_summary(&transitions)
                ),
            );
            }
        }
    }

    // Never uninstall a pre-existing installation. Rollback is limited to an
    // install this window applied (including exit-0 with an unparsable
    // report) or an uncertain one with no install record on disk.
    if install_applied || install_uncertain {
        match run_cli(
            ports.cli,
            CliStep::Uninstall,
            spec.command_timeout,
            &mut counters,
            &mut commands,
        ) {
            Ok(outcome) => match parse_uninstall_report(&outcome.stdout) {
                Ok(preserved) => {
                    preserved_files = preserved;
                }
                Err(message) => {
                    set_failure(&mut failure, format!("uninstall report failed: {message}"));
                }
            },
            Err(step) => set_failure(&mut failure, format!("uninstall failed: {}", step.message)),
        }
    }
    // Restore the foreign WinDivert service to the pre-window journal. The
    // restorer may only start or stop the journaled service; a changed or
    // removed foreign driver is reported as a refusal and fails the window
    // with the full journal instead of being rewritten.
    match ports.restore.restore(&preflight.windivert) {
        Ok(outcome) => {
            transitions.push(Transition::from_observation(
                JournalStep::Restore,
                &outcome.after,
                monotonic_next_at(ports.clock, last_ms(&transitions)),
            ));
            if !outcome.matches_baseline(&preflight.windivert) {
                let explanation = outcome
                    .error
                    .as_deref()
                    .map(sanitize)
                    .unwrap_or_else(|| "restore did not reach the journaled state".to_owned());
                set_failure(
                    &mut failure,
                    format!(
                        "WinDivert restore action '{}' did not return the journaled observation ({}); {}; journal: {}; manual restore is required",
                        outcome.action.as_str(),
                        describe_observation(&outcome.after),
                        explanation,
                        journal_summary(&transitions)
                    ),
                );
            }
            let mut record = outcome;
            record.error = record.error.as_deref().map(sanitize);
            if restore_record.is_none() {
                restore_record = Some(record);
            }
        }
        Err(message) => {
            set_failure(
                &mut failure,
                format!(
                    "WinDivert restore could not read the service: {}; journal: {}; manual restore is required",
                    sanitize(&message),
                    journal_summary(&transitions)
                ),
            );
        }
    }
    // Post-cleanup residue observation (read-only): the AdaptiveDPI service,
    // the install record and both product roots are re-read after
    // uninstall/restore. Every observed piece of residue must be explained by
    // the preserved files the uninstall report named; the service must be
    // gone. A read failure fails the window, and so does any inconsistency —
    // the failure carries the journal for the operator.
    match observe_cleanup(ports.record, ports.adpi_state, &preserved_files) {
        Ok(observed) => {
            if let Err(message) = observed.check() {
                set_failure(
                    &mut failure,
                    format!(
                        "post-cleanup residue check failed: {message}; journal: {}",
                        journal_summary(&transitions)
                    ),
                );
            }
            cleanup = Some(observed);
        }
        Err(message) => {
            set_failure(
                &mut failure,
                format!(
                    "post-cleanup residue check failed: {message}; journal: {}",
                    journal_summary(&transitions)
                ),
            );
        }
    }
    progress!("after restore");

    if !checkpoint_errors.is_empty() {
        set_failure(
            &mut failure,
            format!("checkpoint writes failed: {}", checkpoint_errors.join("; ")),
        );
    }
    let mut outcome = if failure.is_none() {
        Outcome::Pass
    } else {
        Outcome::Fail
    };
    let mut evidence = build_evidence(
        spec,
        nonce,
        mode,
        started_unix_ms,
        ports.clock,
        outcome,
        failure.clone(),
        &counters,
        &install_report,
        &status_before,
        &status_after,
        &commands,
        &transitions,
        observed_config_version,
        &observed_filter_id,
        &restore_record,
        &cleanup,
        &controller,
    );
    let binding = RunBinding {
        mode,
        window_id: &spec.window_id,
        nonce,
        config_version: observed_config_version,
        filter_id: observed_filter_id.as_deref(),
        probe_args: &spec.probe_args,
        commit: &spec.commit,
        binary_sha256: &spec.binary_sha256,
        cli_sha256: &spec.cli_sha256,
        probe_sha256: &spec.probe_sha256,
        windivert_zip_sha256: &spec.windivert_zip_sha256,
        controller_path: &controller.path,
        controller_sha256: &controller.sha256,
        controller_manifest_sha256: &controller.manifest_sha256,
        controller_manifest_commit: &controller.manifest_commit,
    };
    evidence
        .validate_bound(&binding)
        .map_err(|error| LiveError::Evidence(error.to_string()))?;

    // Cleanup is already complete here. A failed final checkpoint cannot hide
    // the cleanup that ran, but it means the window did not finish
    // journaling: fold it into the outcome so the returned failure explains
    // the missing pending document instead of surfacing later as a publish
    // refusal for "failed evidence".
    let pending_path = match store.overwrite_pending(&evidence) {
        Ok(path) => path,
        Err(error) => {
            set_failure(&mut failure, format!("final checkpoint: {error}"));
            outcome = Outcome::Fail;
            evidence = build_evidence(
                spec,
                nonce,
                mode,
                started_unix_ms,
                ports.clock,
                outcome,
                failure.clone(),
                &counters,
                &install_report,
                &status_before,
                &status_after,
                &commands,
                &transitions,
                observed_config_version,
                &observed_filter_id,
                &restore_record,
                &cleanup,
                &controller,
            );
            evidence
                .validate_bound(&binding)
                .map_err(|error| LiveError::Evidence(error.to_string()))?;
            store.pending_path()
        }
    };
    let final_path = if outcome == Outcome::Pass {
        if dry_run {
            Some(
                store
                    .publish_dryrun(&binding, ports.hasher)
                    .map_err(|error| LiveError::Evidence(error.to_string()))?,
            )
        } else {
            Some(
                store
                    .publish_pass(&binding, ports.hasher)
                    .map_err(|error| LiveError::Evidence(error.to_string()))?,
            )
        }
    } else {
        None
    };

    Ok(LiveOutcome {
        evidence,
        staging_dir: store.staging_dir().to_path_buf(),
        pending_path,
        final_path,
    })
}
#[allow(clippy::too_many_arguments)]
fn build_evidence(
    spec: &WindowSpec,
    nonce: &str,
    mode: RunMode,
    started_unix_ms: u64,
    clock: &dyn TimeSource,
    outcome: Outcome,
    failure: Option<String>,
    counters: &Counters,
    install: &Option<InstallReportSummary>,
    status_before: &Option<StatusSnapshot>,
    status_after: &Option<StatusSnapshot>,
    commands: &[CliCommandRecord],
    transitions: &[Transition],
    config_version: Option<u64>,
    filter_id: &Option<String>,
    restore: &Option<RestoreOutcome>,
    cleanup: &Option<CleanupObservation>,
    controller: &ControllerIdentity,
) -> Evidence {
    Evidence {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        mode,
        window_id: spec.window_id.clone(),
        nonce: nonce.to_owned(),
        commit: spec.commit.clone(),
        binary_sha256: spec.binary_sha256.clone(),
        cli_sha256: spec.cli_sha256.clone(),
        probe_sha256: spec.probe_sha256.clone(),
        windivert_zip_sha256: spec.windivert_zip_sha256.clone(),
        controller_path: controller.path.clone(),
        controller_sha256: controller.sha256.clone(),
        controller_manifest_sha256: controller.manifest_sha256.clone(),
        controller_manifest_commit: controller.manifest_commit.clone(),
        config_version,
        filter_id: filter_id.clone(),
        probe_args: spec.probe_args.clone(),
        outcome,
        failure,
        started_unix_ms,
        // The finish time is clamped to both the last journal entry and the
        // start time: a backward clock step after start must not make a
        // completed window look shorter than zero.
        finished_unix_ms: monotonic_next_at(clock, last_ms(transitions).max(started_unix_ms)),
        counters: *counters,
        install: install.clone(),
        status_before: status_before.clone(),
        status_after: status_after.clone(),
        commands: commands.to_vec(),
        transitions: transitions.to_vec(),
        restore: restore.clone(),
        cleanup: cleanup.clone(),
    }
}

/// Keeps the pending document current before and after every transition.
///
/// An interrupted process therefore leaves the last observed state on disk.
/// The first checkpoint uses `create_new` so a reused staging tree fails
/// closed instead of overwriting prior evidence; later checkpoints rewrite
/// the same file. The pending file is never a pass signal: only the final
/// rename (live) or the dry-run rename (rehearsal) publishes.
#[allow(clippy::too_many_arguments)]
fn write_progress(
    store: &EvidenceStore,
    spec: &WindowSpec,
    nonce: &str,
    mode: RunMode,
    started_unix_ms: u64,
    clock: &dyn TimeSource,
    label: &str,
    failure: &Option<String>,
    counters: &Counters,
    install: &Option<InstallReportSummary>,
    status_before: &Option<StatusSnapshot>,
    status_after: &Option<StatusSnapshot>,
    commands: &[CliCommandRecord],
    transitions: &[Transition],
    config_version: Option<u64>,
    filter_id: &Option<String>,
    restore: &Option<RestoreOutcome>,
    cleanup: &Option<CleanupObservation>,
    controller: &ControllerIdentity,
    first: bool,
) -> Result<(), LiveError> {
    let text = failure
        .clone()
        .unwrap_or_else(|| format!("window in progress: {label}"));
    let evidence = build_evidence(
        spec,
        nonce,
        mode,
        started_unix_ms,
        clock,
        Outcome::Fail,
        Some(text),
        counters,
        install,
        status_before,
        status_after,
        commands,
        transitions,
        config_version,
        filter_id,
        restore,
        cleanup,
        controller,
    );
    if first {
        store
            .write_pending(&evidence)
            .map_err(|error| LiveError::Evidence(error.to_string()))?;
    } else {
        store
            .overwrite_pending(&evidence)
            .map_err(|error| LiveError::Evidence(error.to_string()))?;
    }
    Ok(())
}

/// One failed CLI step with its observed output and timing.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StepFailure {
    message: String,
    timed_out: bool,
    exit_code: Option<i32>,
    wall_ms: u64,
    stdout: String,
    stderr: String,
}

fn record_command(
    commands: &mut Vec<CliCommandRecord>,
    step: CliStep,
    exit_code: Option<i32>,
    wall_ms: u64,
    stdout: String,
    stderr: String,
) {
    commands.push(CliCommandRecord {
        step: step.as_str().to_owned(),
        exit_code,
        wall_ms,
        stdout: sanitize(&stdout),
        stderr: sanitize(&stderr),
    });
}

/// Journals one batch of status attempts as repeatable `status` commands.
///
/// Every invocation counts toward `cli_commands` so the command journal
/// mirrors the counter and a passing window carries its polling history.
/// Only the accepted sample of a successful batch (the attached document a
/// poll or sample returns, always the last attempt) can count toward
/// `cli_failures`: a superseded non-zero retry is journaled history, not a
/// pass gate. A failed batch has no accepted sample, so it never counts;
/// the window failure it produces already blocks a pass on its own.
fn record_status_attempts(
    commands: &mut Vec<CliCommandRecord>,
    counters: &mut Counters,
    attempts: Vec<StatusAttempt>,
    accepted: bool,
) {
    let last = attempts.len();
    for (index, attempt) in attempts.into_iter().enumerate() {
        counters.cli_commands = counters.cli_commands.saturating_add(1);
        if accepted && index + 1 == last && attempt.exit_code != Some(0) {
            counters.cli_failures = counters.cli_failures.saturating_add(1);
        }
        record_command(
            commands,
            CliStep::Status,
            attempt.exit_code,
            attempt.wall_ms,
            attempt.stdout,
            attempt.stderr,
        );
    }
}

fn run_cli(
    runner: &dyn CliRunner,
    step: CliStep,
    timeout: std::time::Duration,
    counters: &mut Counters,
    commands: &mut Vec<CliCommandRecord>,
) -> Result<CliOutcome, StepFailure> {
    counters.cli_commands = counters.cli_commands.saturating_add(1);
    match runner.run(step, timeout) {
        Ok(outcome) if outcome.exit_code == 0 => {
            record_command(
                commands,
                step,
                Some(0),
                outcome.wall_ms,
                outcome.stdout.clone(),
                outcome.stderr.clone(),
            );
            Ok(outcome)
        }
        Ok(outcome) => {
            counters.cli_failures = counters.cli_failures.saturating_add(1);
            record_command(
                commands,
                step,
                Some(outcome.exit_code),
                outcome.wall_ms,
                outcome.stdout.clone(),
                outcome.stderr.clone(),
            );
            Err(StepFailure {
                message: sanitize(&format!(
                    "exit code {}{}",
                    outcome.exit_code,
                    cli_error_code_suffix(&outcome.stderr)
                )),
                timed_out: false,
                exit_code: Some(outcome.exit_code),
                wall_ms: outcome.wall_ms,
                stdout: sanitize(&outcome.stdout),
                stderr: sanitize(&outcome.stderr),
            })
        }
        Err(error) => {
            counters.cli_failures = counters.cli_failures.saturating_add(1);
            record_command(
                commands,
                step,
                error.exit_code,
                error.wall_ms,
                error.stdout.clone(),
                error.stderr.clone(),
            );
            Err(cli_failure_text(&error))
        }
    }
}

fn cli_failure_text(error: &CliError) -> StepFailure {
    let suffix = if error.timed_out { " (timeout)" } else { "" };
    let code = error
        .exit_code
        .map(|code| format!(" (exit code {code})"))
        .unwrap_or_default();
    let document = cli_error_code_suffix(&error.stderr);
    StepFailure {
        message: sanitize(&format!("{}{code}{document}{suffix}", error.message)),
        timed_out: error.timed_out,
        exit_code: error.exit_code,
        wall_ms: error.wall_ms,
        stdout: sanitize(&error.stdout),
        stderr: sanitize(&error.stderr),
    }
}

/// Distinguishes an install this window applied from a pre-existing one.
enum InstallStatus {
    /// The CLI installed this window's service; rollback is required.
    Applied(InstallReportSummary),
    /// The CLI exited 0 but the report cannot be parsed; the install path
    /// ran, so rollback still applies and the parse failure is recorded
    /// separately.
    AppliedUnparsable(String),
    /// The service was already installed before this window; it must not be
    /// stopped or uninstalled by this window.
    AlreadyInstalled,
}

/// Verifies one observed status document against the run inputs. SCM Running
/// alone can come from a foreign driver; only a ready document (attached,
/// running, applied) that agrees on the service name and the config version
/// proves this window's pipeline.
/// (The real document carries no binary path, so there is no live gate on
/// it. The filter id stays bound in evidence only when the document reports
/// one, but an operator expectation is never silently ignored: expecting a
/// filter id the document does not report fails the window.)
///
/// Returns None when the sample is accepted, or the failure message.
fn verify_status_sample(sample: &StatusSnapshot, spec: &WindowSpec, label: &str) -> Option<String> {
    if sample.service != STATUS_SERVICE_NAME {
        return Some(format!(
            "{label} service is '{}'; expected '{STATUS_SERVICE_NAME}'",
            sanitize(&sample.service)
        ));
    }
    // The observed configuration version is bound into evidence. An operator
    // --config-version is an optional expectation only; a disagreement fails
    // closed instead of being silently ignored.
    if let Some(expected) = spec.config_version {
        if sample.config_version != expected {
            return Some(format!(
                "{label} config version {} does not match the operator expectation {}",
                sample.config_version, expected
            ));
        }
    }
    if let Some(expected) = spec.filter_id.as_deref() {
        match sample.filter_id.as_deref() {
            Some(observed) if observed == expected => {}
            Some(observed) => {
                return Some(format!(
                    "{label} filter id '{}' does not match the operator expectation '{}'",
                    sanitize(observed),
                    sanitize(expected)
                ));
            }
            None => {
                return Some(format!(
                    "{label} reports no filter id but the operator expects '{}'; \
                     an expectation without an observed value fails closed",
                    sanitize(expected)
                ));
            }
        }
    }
    if !sample.is_attached() {
        return Some(format!(
            "{label} pipeline is '{}'; expected 'attached'",
            sanitize(&sample.pipeline)
        ));
    }
    if sample.state != STATUS_STATE_RUNNING {
        return Some(format!(
            "{label} service state is '{}'; expected 'running'",
            sanitize(&sample.state)
        ));
    }
    if !sample.applied {
        return Some(format!(
            "{label} reports applied=false; the pipeline is not ready"
        ));
    }
    None
}

/// Verifies one start/stop report against the real CLI document shape.
///
/// `adpi-cli start --json` answers `{"status":"ok","state":"running"}` and
/// `stop --json` answers `{"status":"ok","state":"stopped"}`. Exit 0 with a
/// different document is a contract violation and fails the window even
/// though SCM may have changed; cleanup still runs.
///
/// # Errors
///
/// Returns an ASCII message naming the field that did not match.
pub fn verify_state_document(
    stdout: &str,
    step: CliStep,
    expected_state: &str,
) -> Result<(), String> {
    let value: serde_json::Value = serde_json::from_str(stdout.trim())
        .map_err(|error| format!("{step} stdout is not JSON: {error}"))?;
    let field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
    };
    if field("status") != Some("ok") {
        return Err(format!("{step} stdout does not report status ok"));
    }
    match field("state") {
        Some(state) if state == expected_state => Ok(()),
        Some(state) => Err(format!(
            "{step} stdout reports state '{}'; expected '{expected_state}'",
            sanitize(state)
        )),
        None => Err(format!("{step} stdout has no usable state field")),
    }
}

/// Verifies the uninstall report against the real CLI document shape.
///
/// `adpi-cli uninstall --json` answers `{"status":"uninstalled",
/// "install_root":...,"data_root":...}` with an optional `preserved_files`
/// array naming foreign or modified files left in place; exit 0 with another
/// document is a contract violation.
///
/// # Errors
///
/// Returns an ASCII message naming the field that did not match.
pub fn verify_uninstall_document(stdout: &str) -> Result<(), String> {
    parse_uninstall_report(stdout).map(|_| ())
}

/// Parses the uninstall report, returning preserved files.
///
/// The `preserved_files` array is optional: absent means nothing was
/// preserved. When present it must be an array of non-empty ASCII names.
///
/// # Errors
///
/// Returns an ASCII message naming the field that did not match.
pub fn parse_uninstall_report(stdout: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value = serde_json::from_str(stdout.trim())
        .map_err(|error| format!("uninstall stdout is not JSON: {error}"))?;
    let field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
    };
    if field("status") != Some("uninstalled") {
        return Err("uninstall stdout does not report status uninstalled".to_owned());
    }
    for name in ["install_root", "data_root"] {
        if field(name).is_none() {
            return Err(format!("uninstall stdout has no usable field '{name}'"));
        }
    }
    match value.get("preserved_files") {
        None => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            let mut preserved = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(name) if !name.is_empty() && crate::text::is_ascii_text(name) => {
                        preserved.push(name.to_owned());
                    }
                    _ => {
                        return Err(
                            "uninstall stdout has no usable preserved_files entry".to_owned()
                        );
                    }
                }
            }
            Ok(preserved)
        }
        Some(_) => Err("uninstall stdout has no usable preserved_files field".to_owned()),
    }
}

/// Reads the post-cleanup residue and the AdaptiveDPI service state.
///
/// The install record, both product roots and the service are read read-only
/// through their ports; nothing is created or deleted. The preserved list
/// comes from the uninstall report and explains residue that is kept by
/// design. [CleanupObservation::check] decides whether the observation is a
/// consistent post-cleanup picture.
fn observe_cleanup(
    record: &dyn InstallRecordCheck,
    adpi_state: &dyn StateReader,
    preserved_files: &[String],
) -> Result<CleanupObservation, String> {
    let record_present = record
        .is_installed()
        .map_err(|message| sanitize(&message))?;
    let roots = record
        .inspect_roots()
        .map_err(|message| sanitize(&message))?;
    let adpi_state = adpi_state
        .read()
        .map_err(|message| sanitize(&message))?
        .state;
    let residue = record
        .residual_entries()
        .map_err(|message| sanitize(&message))?;
    Ok(CleanupObservation {
        record_present,
        install_root_exists: roots.install_root_exists,
        data_root_exists: roots.data_root_exists,
        adpi_state,
        preserved_files: preserved_files.to_vec(),
        install_entries: residue.install_entries,
        data_entries: residue.data_entries,
    })
}

/// One-line description of a service observation for failure messages.
fn describe_observation(observed: &ServiceObservation) -> String {
    format!(
        "'{}' ({} / '{}')",
        observed.state,
        observed.start_type,
        observed.image_path.as_deref().unwrap_or("absent")
    )
}

/// Renders the transition journal as one ASCII line for a failure message.
///
/// Attached to every restore failure: the operator sees the pre-window
/// baseline, each observed transition and the final state in one place, even
/// when the restorer refused to touch a changed foreign driver.
fn journal_summary(transitions: &[Transition]) -> String {
    transitions
        .iter()
        .map(|entry| {
            format!(
                "{}={} ({}{})",
                entry.step.as_str(),
                entry.windivert,
                entry.start_type.map_or_else(
                    || "unknown".to_owned(),
                    |start| match entry.raw_start_type {
                        Some(raw) if start == crate::state::ServiceStartType::Unknown => {
                            format!("unknown({raw})")
                        }
                        _ => start.as_str().to_owned(),
                    }
                ),
                entry
                    .image_path
                    .as_deref()
                    .map(|path| format!(",{path}"))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Synthetic preflight report for a dry run.
///
/// The rehearsal must exercise the journal and the restore gate without an
/// SCM read: this report stands in for a machine whose foreign WinDivert
/// driver is running from the system driver directory.
fn dry_run_preflight(clock: &dyn TimeSource) -> PreflightReport {
    PreflightReport {
        windivert: ServiceObservation {
            state: WindivertState::Running,
            start_type: crate::state::ServiceStartType::System,
            image_path: Some("C:\\Windows\\System32\\drivers\\WinDivert64.sys".to_owned()),
            raw_start_type: Some(1),
        },
        pre_existing_install: false,
        output_dir_exists: false,
        install_root_exists: false,
        data_root_exists: false,
        adpi_service: WindivertState::Absent,
        elevated: true,
        ready: true,
        not_ready_reason: None,
        observed_unix_ms: clock.unix_ms(),
    }
}

/// Classifies the install command output from both streams.
///
/// A CLI exit 0 always counts as applied for rollback, even when the report
/// cannot be parsed; only an already-installed document blocks the window
/// without cleanup.
fn classify_install(stdout: &str, stderr: &str) -> InstallStatus {
    if is_already_installed(stdout, stderr) {
        return InstallStatus::AlreadyInstalled;
    }
    match parse_install_report(stdout) {
        Ok(report) => InstallStatus::Applied(report),
        Err(message) => InstallStatus::AppliedUnparsable(message),
    }
}

/// Returns true when either stream carries an already-installed document.
///
/// The real CLI writes error documents to stderr with exit 1, so stderr is
/// checked first; stdout follows for producers that merge the streams. The
/// gate is the machine-readable `code` field (with the legacy
/// `status: already_installed` spelling accepted), never a substring.
fn is_already_installed(stdout: &str, stderr: &str) -> bool {
    is_already_installed_doc(stderr) || is_already_installed_doc(stdout)
}

/// Returns true when one stream is an already-installed JSON document.
fn is_already_installed_doc(text: &str) -> bool {
    // The real CLI writes the machine-readable error document to stderr; the
    // legacy `status` spelling is still accepted for older producers.
    if let Some(document) = crate::cli::parse_cli_error_document(text) {
        return document.code == "already_installed";
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    value.get("code").and_then(serde_json::Value::as_str) == Some("already_installed")
        || value.get("status").and_then(serde_json::Value::as_str) == Some("already_installed")
}

/// Returns ` (code)` when a failed CLI stream carries an error document.
///
/// The window never gates on the message text, but surfacing the stable
/// `code` makes an evidence failure explain itself without dumping a stream.
fn cli_error_code_suffix(stderr: &str) -> String {
    crate::cli::parse_cli_error_document(stderr)
        .map(|document| format!(" ({})", sanitize(&document.code)))
        .unwrap_or_default()
}

/// Parses the install command stdout into the evidence-bound report.
///
/// # Errors
///
/// Returns a precise ASCII message when the stdout is not the expected
/// install JSON document.
pub fn parse_install_report(stdout: &str) -> Result<InstallReportSummary, String> {
    let value: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|error| format!("install stdout is not JSON: {error}"))?;
    if value.get("status").and_then(serde_json::Value::as_str) != Some("installed") {
        return Err("install stdout does not report status installed".to_owned());
    }
    let field = |name: &str| {
        let text = value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| format!("install stdout has no usable field '{name}'"))?;
        if !is_ascii_text(text) {
            return Err(format!("install stdout field '{name}' is not ASCII text"));
        }
        Ok(text.to_owned())
    };
    let install_root = field("install_root")?;
    let data_root = field("data_root")?;
    let state = field("state")?;
    // The install contract pins a registered but stopped service; any other
    // state means the command did more than install (or speaks a different
    // contract), so the report is refused instead of being carried into
    // evidence as an excuse for a running service.
    if !install_report_state_allowed(&state) {
        return Err(format!(
            "install stdout reports state '{}', but install must leave the service stopped or installed",
            sanitize(&state)
        ));
    }
    Ok(InstallReportSummary {
        install_root,
        data_root,
        state,
    })
}

/// Last recorded journal time, or zero for an empty journal.
fn last_ms(transitions: &[Transition]) -> u64 {
    transitions.last().map_or(0, |entry| entry.unix_ms)
}

/// Current clock reading, never earlier than the previous journal time.
/// A backward wall-clock step cannot make evidence timestamps regress.
fn monotonic_next_at(clock: &dyn TimeSource, previous: u64) -> u64 {
    clock.unix_ms().max(previous)
}

#[allow(clippy::too_many_arguments)]
fn read_state(
    reader: &dyn StateReader,
    step: JournalStep,
    label: &str,
    require_running: bool,
    previous_ms: u64,
    clock: &dyn TimeSource,
    transitions: &mut Vec<Transition>,
    failure: &mut Option<String>,
) -> Option<ServiceObservation> {
    let observed = match reader.read() {
        Ok(observed) => observed,
        Err(message) => {
            set_failure(
                failure,
                format!(
                    "{label} WinDivert state read failed: {}",
                    sanitize(&message)
                ),
            );
            return None;
        }
    };
    // A backward wall clock may never invalidate otherwise valid evidence.
    transitions.push(Transition::from_observation(
        step,
        &observed,
        monotonic_next_at(clock, previous_ms),
    ));
    if require_running && observed.state != WindivertState::Running {
        set_failure(
            failure,
            format!(
                "{label} WinDivert state is '{}'; it must be running after install and start",
                observed.state
            ),
        );
    }
    Some(observed)
}
/// Appends one failure to the window's explanation. Earlier steps gate later
/// ones with `failure.is_none()`, but cleanup (stop, uninstall, WinDivert
/// restore and the residue read) always runs: a restore refusal or unexpected
/// residue must never be hidden behind an earlier probe/CLI failure.
fn set_failure(failure: &mut Option<String>, message: impl Into<String>) {
    let sanitized = sanitize(&message.into());
    let message = if sanitized.is_empty() {
        "unspecified failure".to_owned()
    } else {
        sanitized
    };
    match failure {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&message);
        }
        None => *failure = Some(message),
    }
}

fn probe_failure(report: &ProbeReport) -> Option<String> {
    if report.timed_out {
        return Some(format!(
            "probe timed out after {} ms and was killed",
            report.wall_ms
        ));
    }
    if let Some(code) = report.exit_code {
        if code != 0 {
            return Some(format!("probe exited with code {code}"));
        }
    } else {
        return Some("probe ended without an exit code".to_owned());
    }
    if report.active_processes_at_close != 0 {
        return Some(format!(
            "probe left {} active process(es) at close",
            report.active_processes_at_close
        ));
    }
    if report.leftover_processes_terminated != 0 {
        return Some(format!(
            "probe leaked {} process(es); they were terminated",
            report.leftover_processes_terminated
        ));
    }
    None
}

impl Counters {
    fn apply(&mut self, report: &ProbeReport) {
        self.probe_exit_code = report.exit_code;
        self.probe_timed_out = report.timed_out;
        self.probe_killed = report.killed;
        self.leftover_processes_terminated = report.leftover_processes_terminated;
        self.active_processes_at_close = report.active_processes_at_close;
        self.total_processes = report.total_processes;
        self.probe_wall_ms = report.wall_ms;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    #[cfg(feature = "live-mode")]
    use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
    #[cfg(feature = "live-mode")]
    use crate::controller::{ControllerIdentity, ControllerSource};
    #[cfg(feature = "live-mode")]
    use crate::evidence::{Outcome, StagingFactory, EVIDENCE_FINAL_FILE, EVIDENCE_PENDING_FILE};
    use crate::hash::FileHasher;
    use crate::orchestrator::{
        preflight_document, run_preflight, validated_install_paths, ElevationCheck,
        InstallRecordCheck, InstallRoots, PreflightError, ResidualEntries, VerifierCheck,
    };
    #[cfg(feature = "live-mode")]
    use crate::orchestrator::{run_live, run_live_for_test, LiveError, Ports};
    #[cfg(feature = "live-mode")]
    use crate::orchestrator::{TimeSource, WallClock};
    #[cfg(feature = "live-mode")]
    use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
    use crate::spec::{Mode, WindowSpec};
    #[cfg(feature = "live-mode")]
    use crate::state::{RestoreAction, RestoreOutcome, StateRestorer};
    use crate::state::{ServiceObservation, StateReader, WindivertState};
    #[cfg(feature = "live-mode")]
    use crate::status::{
        StatusAttempt, StatusPoll, StatusSampler, StatusSnapshot, STATUS_STATE_RUNNING,
    };
    use crate::text::display_path;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct FixedHasher(&'static str);

    impl FileHasher for FixedHasher {
        fn sha256_file(&self, _path: &Path) -> Result<String, String> {
            Ok(self.0.to_owned())
        }
    }

    #[cfg(feature = "live-mode")]
    struct PanicHasher;

    #[cfg(feature = "live-mode")]
    impl FileHasher for PanicHasher {
        fn sha256_file(&self, _path: &Path) -> Result<String, String> {
            panic!("preflight must not hash in this test")
        }
    }

    struct SequenceState {
        states: RefCell<VecDeque<Result<WindivertState, String>>>,
    }

    impl SequenceState {
        fn running(times: usize) -> Self {
            Self {
                states: RefCell::new(
                    (0..times)
                        .map(|_| Ok(WindivertState::Running))
                        .collect::<VecDeque<_>>(),
                ),
            }
        }

        fn from(states: Vec<Result<WindivertState, String>>) -> Self {
            Self {
                states: RefCell::new(states.into()),
            }
        }
    }

    impl StateReader for SequenceState {
        fn read(&self) -> Result<ServiceObservation, String> {
            let state = self
                .states
                .borrow_mut()
                .pop_front()
                .unwrap_or(Ok(WindivertState::Running))?;
            // A passing window journals the start type and image path at
            // pre-window/after-install/restore; the fake must carry the same
            // read-only identity the production SCM reader returns, including
            // the absent case (`ServiceObservation::new(Absent)`: unknown
            // start type and no image path, exactly as `ScmStateReader`
            // reports a missing service).
            if state == WindivertState::Absent {
                return Ok(ServiceObservation::new(WindivertState::Absent));
            }
            Ok(ServiceObservation {
                state,
                start_type: crate::state::ServiceStartType::System,
                image_path: Some(
                    "C:\\\\Windows\\\\System32\\\\drivers\\\\WinDivert64.sys".to_owned(),
                ),
                raw_start_type: Some(1),
            })
        }
    }

    /// A read-only fake that always reports an absent AdaptiveDPI service.
    struct AbsentState;

    impl StateReader for AbsentState {
        fn read(&self) -> Result<ServiceObservation, String> {
            Ok(ServiceObservation::new(WindivertState::Absent))
        }
    }

    const ABSENT_STATE: AbsentState = AbsentState;

    #[cfg(feature = "live-mode")]
    struct PanicState;

    #[cfg(feature = "live-mode")]
    impl StateReader for PanicState {
        fn read(&self) -> Result<ServiceObservation, String> {
            panic!("live must check elevation before reading state")
        }
    }

    struct FakeElevation(bool);

    impl ElevationCheck for FakeElevation {
        fn is_elevated(&self) -> Result<bool, String> {
            Ok(self.0)
        }
    }

    struct FakeRecord(bool);

    impl InstallRecordCheck for FakeRecord {
        fn is_installed(&self) -> Result<bool, String> {
            Ok(self.0)
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Ok(InstallRoots::default())
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Ok(ResidualEntries::default())
        }
    }

    struct FailingRecord;

    impl InstallRecordCheck for FailingRecord {
        fn is_installed(&self) -> Result<bool, String> {
            Err("the install record cannot be inspected".to_owned())
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Err("the product root cannot be inspected".to_owned())
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Err("the product root cannot be listed".to_owned())
        }
    }

    /// Residue left without `install.json`; a fake record alone cannot
    /// express this readiness input.
    struct FakeRoots(InstallRoots);

    impl InstallRecordCheck for FakeRoots {
        fn is_installed(&self) -> Result<bool, String> {
            Ok(false)
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Ok(self.0)
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Ok(ResidualEntries::default())
        }
    }

    struct FailingRoots;

    impl InstallRecordCheck for FailingRoots {
        fn is_installed(&self) -> Result<bool, String> {
            Ok(false)
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Err("the product root cannot be inspected".to_owned())
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Err("the product root cannot be listed".to_owned())
        }
    }

    const NO_RECORD: FakeRecord = FakeRecord(false);
    const WITH_RECORD: FakeRecord = FakeRecord(true);
    #[cfg(feature = "live-mode")]
    const WALL_CLOCK: WallClock = WallClock;

    /// Restorer that reports the service already matching the journal.
    ///
    /// Most transition tests inject an unchanged baseline; the restore gate is
    /// covered by its own doubles below.
    #[cfg(feature = "live-mode")]
    struct NoopRestorer;

    #[cfg(feature = "live-mode")]
    impl StateRestorer for NoopRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            })
        }
    }

    #[cfg(feature = "live-mode")]
    const RESTORER: NoopRestorer = NoopRestorer;

    /// Controller source that reports the staged test identity.
    ///
    /// The manifest commit equals the `spec()` commit so the attestation
    /// gate passes; mismatch cases use their own doubles below.
    #[cfg(feature = "live-mode")]
    struct StubController;

    #[cfg(feature = "live-mode")]
    impl ControllerSource for StubController {
        fn identity(&self) -> Result<ControllerIdentity, String> {
            Ok(ControllerIdentity {
                path: r"C:\Staging\adpi-window.exe".to_owned(),
                sha256: HASH.to_owned(),
                manifest_sha256: OTHER_HASH.to_owned(),
                manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                manifest_cli_sha256: HASH.to_owned(),
                manifest_binary_sha256: HASH.to_owned(),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    const STUB_CONTROLLER: StubController = StubController;

    /// Restorer that refuses because the foreign service no longer matches
    /// the journal (the phase-2 foreign-state mismatch case).
    #[cfg(feature = "live-mode")]
    struct RefusingRestorer;

    #[cfg(feature = "live-mode")]
    impl StateRestorer for RefusingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            let mut stopped = baseline.clone();
            stopped.state = WindivertState::NotRunning;
            let after = ServiceObservation::new(WindivertState::Absent);
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::Refused,
                before: stopped,
                after,
                attempts: 0,
                error: Some("the journaled service is no longer registered".to_owned()),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    const REFUSING_RESTORER: RefusingRestorer = RefusingRestorer;

    /// Restorer that verified-deletes a window-created service for an Absent
    /// baseline, mirroring the production `ScmRestorer` delete path: the
    /// pre-window journal is Absent, the window-created service is present
    /// before cleanup and gone after it.
    #[cfg(feature = "live-mode")]
    struct DeletingRestorer;

    #[cfg(feature = "live-mode")]
    impl StateRestorer for DeletingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            assert_eq!(baseline.state, WindivertState::Absent);
            // Production deletes on the first (pre-uninstall) call and then
            // observes the journaled baseline; a second Delete would hide a
            // record that failed to survive the post-uninstall observation.
            let first =
                DELETING_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            if !first {
                return Ok(RestoreOutcome {
                    service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                    action: RestoreAction::None,
                    before: baseline.clone(),
                    after: baseline.clone(),
                    attempts: 0,
                    error: None,
                });
            }
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::Delete,
                before: ServiceObservation {
                    state: WindivertState::Running,
                    start_type: crate::state::ServiceStartType::Manual,
                    image_path: Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned()),
                    raw_start_type: Some(3),
                },
                after: baseline.clone(),
                attempts: 1,
                error: None,
            })
        }
    }

    #[cfg(feature = "live-mode")]
    static DELETING_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[cfg(feature = "live-mode")]
    const DELETING_RESTORER: DeletingRestorer = DeletingRestorer;

    /// Restorer whose first (pre-uninstall) call fails to unload the driver and
    /// whose second observes the journaled baseline: the failure must survive
    /// into the outcome instead of being erased by the later no-op.
    #[cfg(feature = "live-mode")]
    struct CleanupFailingRestorer;

    #[cfg(feature = "live-mode")]
    impl StateRestorer for CleanupFailingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            assert_eq!(baseline.state, WindivertState::Absent);
            let first =
                CLEANUP_FAILING_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            if first {
                return Err("service control manager refused to stop the driver".to_owned());
            }
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            })
        }
    }

    #[cfg(feature = "live-mode")]
    static CLEANUP_FAILING_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Restorer that reports `Failed` although the observation equals the
    /// baseline: the window must fail on its own instead of leaving it to
    /// evidence validation.
    #[cfg(feature = "live-mode")]
    struct FailedRestorer;

    #[cfg(feature = "live-mode")]
    impl StateRestorer for FailedRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            let first =
                FAILED_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            if !first {
                return Ok(RestoreOutcome {
                    service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                    action: RestoreAction::None,
                    before: baseline.clone(),
                    after: baseline.clone(),
                    attempts: 0,
                    error: None,
                });
            }
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::Failed,
                before: ServiceObservation {
                    state: WindivertState::Running,
                    start_type: crate::state::ServiceStartType::Manual,
                    image_path: Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned()),
                    raw_start_type: Some(3),
                },
                after: baseline.clone(),
                attempts: 1,
                error: Some("the stop request failed".to_owned()),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    static FAILED_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Set once the uninstall step runs, so the ordering restorer can prove
    /// that the cleanup restore happened earlier.
    #[cfg(feature = "live-mode")]
    static UNINSTALL_SEEN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    #[cfg(feature = "live-mode")]
    struct OrderWatchingCli {
        inner: FakeCli,
    }

    #[cfg(feature = "live-mode")]
    impl CliRunner for OrderWatchingCli {
        fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
            if step == CliStep::Uninstall {
                UNINSTALL_SEEN.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.inner.run(step, timeout)
        }
    }

    /// First restore must run before uninstall; the second observation runs
    /// after it and is not checked.
    #[cfg(feature = "live-mode")]
    struct OrderAssertingRestorer;

    #[cfg(feature = "live-mode")]
    static ORDER_RESTORE_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[cfg(feature = "live-mode")]
    impl StateRestorer for OrderAssertingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            let call = ORDER_RESTORE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                assert!(
                    !UNINSTALL_SEEN.load(std::sync::atomic::Ordering::SeqCst),
                    "the cleanup restore must run before uninstall"
                );
                return Ok(RestoreOutcome {
                    service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                    action: RestoreAction::Delete,
                    before: ServiceObservation {
                        state: WindivertState::Running,
                        start_type: crate::state::ServiceStartType::Manual,
                        image_path: Some(
                            r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned(),
                        ),
                        raw_start_type: Some(3),
                    },
                    after: baseline.clone(),
                    attempts: 1,
                    error: None,
                });
            }
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            })
        }
    }

    #[cfg(feature = "live-mode")]
    const FAILED_RESTORER: FailedRestorer = FailedRestorer;

    #[cfg(feature = "live-mode")]
    const ORDER_ASSERTING_RESTORER: OrderAssertingRestorer = OrderAssertingRestorer;

    /// Counts how many times a restorer was asked to act, without touching
    /// anything. Used to prove the pre-uninstall guard.
    #[cfg(feature = "live-mode")]
    struct CountingRestorer;

    #[cfg(feature = "live-mode")]
    static COUNTING_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[cfg(feature = "live-mode")]
    impl StateRestorer for CountingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            COUNTING_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            })
        }
    }

    #[cfg(feature = "live-mode")]
    const COUNTING_RESTORER: CountingRestorer = CountingRestorer;

    #[cfg(feature = "live-mode")]
    const CLEANUP_FAILING_RESTORER: CleanupFailingRestorer = CleanupFailingRestorer;

    /// Controller source whose manifest names a different commit than the
    /// attested one: the window must refuse before any side effect.
    #[cfg(feature = "live-mode")]
    struct WrongCommitController;

    #[cfg(feature = "live-mode")]
    impl ControllerSource for WrongCommitController {
        fn identity(&self) -> Result<ControllerIdentity, String> {
            Ok(ControllerIdentity {
                path: r"C:\Staging\adpi-window.exe".to_owned(),
                sha256: HASH.to_owned(),
                manifest_sha256: OTHER_HASH.to_owned(),
                manifest_commit: "ffffffffffffffffffffffffffffffffffffffff".to_owned(),
                manifest_cli_sha256: HASH.to_owned(),
                manifest_binary_sha256: HASH.to_owned(),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    struct FakeCli {
        calls: RefCell<Vec<CliStep>>,
        fail_at: Option<CliStep>,
        timeout_at: Option<CliStep>,
        corrupt_install: bool,
        already_installed: bool,
        ok_but_already_installed: bool,
        uninstall_preserved: Vec<String>,
    }

    #[cfg(feature = "live-mode")]
    const ALREADY_INSTALLED_JSON: &str =
        "{\"status\":\"error\",\"code\":\"already_installed\",\"message\":\"service already installed\"}";

    const INSTALL_JSON: &str =
        "{\"status\":\"installed\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"state\":\"stopped\"}";

    #[cfg(feature = "live-mode")]
    impl FakeCli {
        fn ok() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: false,
                already_installed: false,
                ok_but_already_installed: false,
                uninstall_preserved: Vec::new(),
            }
        }

        fn failing(step: CliStep) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: Some(step),
                timeout_at: None,
                corrupt_install: false,
                already_installed: false,
                ok_but_already_installed: false,
                uninstall_preserved: Vec::new(),
            }
        }

        fn timeout_at(step: CliStep) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: Some(step),
                corrupt_install: false,
                already_installed: false,
                ok_but_already_installed: false,
                uninstall_preserved: Vec::new(),
            }
        }

        fn corrupt_install_report() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: true,
                already_installed: false,
                ok_but_already_installed: false,
                uninstall_preserved: Vec::new(),
            }
        }

        fn already_installed() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: false,
                already_installed: true,
                ok_but_already_installed: false,
                uninstall_preserved: Vec::new(),
            }
        }

        fn ok_but_already_installed() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: false,
                already_installed: false,
                ok_but_already_installed: true,
                uninstall_preserved: Vec::new(),
            }
        }

        fn preserving(preserved: Vec<String>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: false,
                already_installed: false,
                ok_but_already_installed: false,
                uninstall_preserved: preserved,
            }
        }

        fn calls(&self) -> Vec<CliStep> {
            self.calls.borrow().clone()
        }
    }

    #[cfg(feature = "live-mode")]
    impl CliRunner for FakeCli {
        fn run(&self, step: CliStep, _timeout: Duration) -> Result<CliOutcome, CliError> {
            self.calls.borrow_mut().push(step);
            if self.fail_at == Some(step) {
                return Err(CliError {
                    step,
                    message: "fake failure".to_owned(),
                    timed_out: false,
                    exit_code: Some(1),
                    wall_ms: 1,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if self.timeout_at == Some(step) {
                return Err(CliError {
                    step,
                    message: "fake timeout; the job was terminated".to_owned(),
                    timed_out: true,
                    exit_code: None,
                    wall_ms: 30_000,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if step == CliStep::Install && self.already_installed {
                // Like the real CLI: the error document goes to stderr with
                // exit 1, and stdout stays empty.
                return Err(CliError {
                    step,
                    message: "already installed".to_owned(),
                    timed_out: false,
                    exit_code: Some(1),
                    wall_ms: 1,
                    stdout: String::new(),
                    stderr: ALREADY_INSTALLED_JSON.to_owned(),
                });
            }
            let stdout = match step {
                CliStep::Install => {
                    if self.corrupt_install {
                        "not json".to_owned()
                    } else if self.ok_but_already_installed {
                        "{\"status\":\"already_installed\"}".to_owned()
                    } else {
                        INSTALL_JSON.to_owned()
                    }
                }
                // The real CLI answers each lifecycle command with one
                // machine-readable document; the fake follows that contract.
                CliStep::Start => "{\"status\":\"ok\",\"state\":\"running\"}".to_owned(),
                CliStep::Stop => "{\"status\":\"ok\",\"state\":\"stopped\"}".to_owned(),
                CliStep::Uninstall => {
                    if self.uninstall_preserved.is_empty() {
                        "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
                            .to_owned()
                    } else {
                        serde_json::json!({
                            "status": "uninstalled",
                            "install_root": "C:/x",
                            "data_root": "C:/y",
                            "preserved_files": self.uninstall_preserved,
                        })
                        .to_string()
                    }
                }
                CliStep::Status => String::new(),
            };
            Ok(CliOutcome {
                exit_code: 0,
                wall_ms: 1,
                stdout,
                stderr: String::new(),
            })
        }
    }

    /// Scripted pipeline status sampler.
    ///
    /// Tests queue poll/sample responses; an unattached poll response is
    /// skipped like the production sampler skips it, so a script of several
    /// unattached documents proves the bounded poll waits for attachment.
    /// One attempt-level scripted poll: journaled attempts plus the batch result.
    #[cfg(feature = "live-mode")]
    type ScriptedPoll = (Vec<StatusAttempt>, Result<StatusSnapshot, String>);

    #[cfg(feature = "live-mode")]
    struct FakeStatus {
        polls: RefCell<VecDeque<Result<StatusSnapshot, String>>>,
        singles: RefCell<VecDeque<Result<StatusSnapshot, String>>>,
        poll_calls: RefCell<u32>,
        single_calls: RefCell<u32>,
        raw_polls: RefCell<VecDeque<ScriptedPoll>>,
    }

    #[cfg(feature = "live-mode")]
    impl FakeStatus {
        fn attached(spec: &WindowSpec) -> Self {
            // The real document only carries touched counters
            // (`pipeline.direct`, `pipeline.packets`); absent keys read as
            // zero, so `injected` is deliberately left out here.
            let mut before = matching_doc(spec);
            before.counters.insert("pipeline.direct".to_owned(), 9);
            before.counters.insert("pipeline.packets".to_owned(), 11);
            let mut after = before.clone();
            after.counters.insert("pipeline.direct".to_owned(), 14);
            after.counters.insert("pipeline.packets".to_owned(), 12);
            Self {
                polls: RefCell::new(vec![Ok(before)].into()),
                singles: RefCell::new(vec![Ok(after)].into()),
                poll_calls: RefCell::new(0),
                single_calls: RefCell::new(0),
                raw_polls: RefCell::new(VecDeque::new()),
            }
        }

        fn scripted(
            polls: Vec<Result<StatusSnapshot, String>>,
            singles: Vec<Result<StatusSnapshot, String>>,
        ) -> Self {
            Self {
                polls: RefCell::new(polls.into()),
                singles: RefCell::new(singles.into()),
                poll_calls: RefCell::new(0),
                single_calls: RefCell::new(0),
                raw_polls: RefCell::new(VecDeque::new()),
            }
        }

        /// A poll scripted at the attempt level: the queued attempts are
        /// journaled verbatim (including a non-zero superseded retry) and the
        /// paired result decides the batch, so a retry-then-attached poll is
        /// scriptable without changing the document-level scripted poll.
        fn scripted_raw(
            polls: Vec<(Vec<StatusAttempt>, Result<StatusSnapshot, String>)>,
            singles: Vec<Result<StatusSnapshot, String>>,
        ) -> Self {
            Self {
                polls: RefCell::new(VecDeque::new()),
                singles: RefCell::new(singles.into()),
                poll_calls: RefCell::new(0),
                single_calls: RefCell::new(0),
                raw_polls: RefCell::new(polls.into()),
            }
        }
    }

    #[cfg(feature = "live-mode")]
    impl FakeStatus {
        fn attempt(document: &StatusSnapshot) -> StatusAttempt {
            StatusAttempt {
                exit_code: Some(0),
                wall_ms: 1,
                stdout: serde_json::to_string(document).unwrap_or_default(),
                stderr: String::new(),
            }
        }

        fn failed_attempt(message: &str) -> StatusAttempt {
            StatusAttempt {
                exit_code: Some(1),
                wall_ms: 1,
                stdout: String::new(),
                stderr: message.to_owned(),
            }
        }
    }

    #[cfg(feature = "live-mode")]
    impl StatusSampler for FakeStatus {
        fn poll_until_attached(
            &self,
            _timeout: Duration,
            attempts: &mut Vec<StatusAttempt>,
        ) -> Result<StatusPoll, String> {
            *self.poll_calls.borrow_mut() += 1;
            if let Some((scripted, result)) = self.raw_polls.borrow_mut().pop_front() {
                let count = scripted.len() as u32;
                attempts.extend(scripted);
                return result.map(|document| StatusPoll {
                    document,
                    attempts: count,
                });
            }
            let mut count = 0u32;
            // Like the production sampler, the fake keeps polling past a
            // non-ready document and reports the last reason on exhaustion.
            let mut last: Option<String> = None;
            loop {
                match self.polls.borrow_mut().pop_front() {
                    Some(Ok(document)) => {
                        count = count.saturating_add(1);
                        attempts.push(Self::attempt(&document));
                        if document.is_ready() {
                            return Ok(StatusPoll {
                                document,
                                attempts: count,
                            });
                        }
                        last = Some(if !document.is_attached() {
                            "pipeline is not attached".to_owned()
                        } else if document.state != STATUS_STATE_RUNNING {
                            format!("service state is '{}'; expected 'running'", document.state)
                        } else if !document.applied {
                            "pipeline reports applied=false; the pipeline is not ready".to_owned()
                        } else {
                            "pipeline is not ready".to_owned()
                        });
                    }
                    Some(Err(message)) => {
                        attempts.push(Self::failed_attempt(&message));
                        return Err(message);
                    }
                    None => {
                        return Err(match last {
                            Some(reason) => {
                                format!("fake status: no more scripted polls; last: {reason}")
                            }
                            None => "fake status: no more scripted polls".to_owned(),
                        });
                    }
                }
            }
        }

        fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String> {
            *self.single_calls.borrow_mut() += 1;
            match self.singles.borrow_mut().pop_front() {
                Some(Ok(document)) => {
                    attempts.push(Self::attempt(&document));
                    if document.is_ready() {
                        Ok(document)
                    } else {
                        Err("pipeline is not ready after the probe".to_owned())
                    }
                }
                Some(Err(message)) => {
                    attempts.push(Self::failed_attempt(&message));
                    Err(message)
                }
                None => Err("fake status: no more scripted samples".to_owned()),
            }
        }
    }

    #[cfg(feature = "live-mode")]
    fn matching_doc(spec: &WindowSpec) -> StatusSnapshot {
        StatusSnapshot {
            service: "AdaptiveDPI".to_owned(),
            state: "running".to_owned(),
            pipeline: "attached".to_owned(),
            applied: true,
            config_version: spec.config_version.unwrap_or(0),
            filter_id: spec.filter_id.clone(),
            success: 10,
            failure: 1,
            fail_open: 0,
            queue_drops: 1,
            strategy_switches: 0,
            counters: std::collections::BTreeMap::new(),
        }
    }

    /// Hasher that answers the pinned hash on the first read of each path and
    /// a mismatch on any re-read, proving every input is re-hashed before its
    /// first use: the second read of the same path must fail before any CLI
    /// call runs.
    #[cfg(feature = "live-mode")]
    struct CountingHasher {
        reads: RefCell<Vec<PathBuf>>,
    }

    #[cfg(feature = "live-mode")]
    impl FileHasher for CountingHasher {
        fn sha256_file(&self, path: &Path) -> Result<String, String> {
            let mut reads = self.reads.borrow_mut();
            let seen = reads.iter().any(|seen| seen == path);
            reads.push(path.to_path_buf());
            if seen {
                Ok(OTHER_HASH.to_owned())
            } else {
                Ok(HASH.to_owned())
            }
        }
    }

    /// Hasher that flips only the second read of the WinDivert ZIP, proving
    /// the package is re-hashed immediately before the install that consumes
    /// it: preflight passes, the pre-use ZIP re-hash fails, and no CLI call
    /// may run.
    #[cfg(feature = "live-mode")]
    struct ZipFlipHasher {
        reads: RefCell<Vec<PathBuf>>,
    }

    #[cfg(feature = "live-mode")]
    impl FileHasher for ZipFlipHasher {
        fn sha256_file(&self, path: &Path) -> Result<String, String> {
            let mut reads = self.reads.borrow_mut();
            let seen = reads.iter().any(|seen| seen == path);
            reads.push(path.to_path_buf());
            let is_zip = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("windivert.zip"));
            if seen && is_zip {
                Ok(OTHER_HASH.to_owned())
            } else {
                Ok(HASH.to_owned())
            }
        }
    }

    struct AcceptVerifier;

    impl VerifierCheck for AcceptVerifier {
        fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
            Ok(script.to_path_buf())
        }
    }

    struct RejectVerifier;

    impl VerifierCheck for RejectVerifier {
        fn check(&self, _script: &Path, _root: &Path) -> Result<PathBuf, String> {
            Err("the WinDivert verifier script is untrusted".to_owned())
        }
    }

    /// An executable in an operator-writable directory.
    struct RejectProbeLocation;

    impl VerifierCheck for RejectProbeLocation {
        fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
            Ok(script.to_path_buf())
        }

        fn check_probe_location(&self, probe: &Path) -> Result<PathBuf, String> {
            Err(format!(
                "{} is writable by the operator",
                display_path(probe)
            ))
        }
    }

    /// An archive that disagrees with the official trust anchor.
    struct RejectAnchor;

    impl VerifierCheck for RejectAnchor {
        fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
            Ok(script.to_path_buf())
        }

        fn check_archive_pin(&self, _zip: &Path) -> Result<(), String> {
            Err("the ZIP does not match the pinned WinDivert trust anchor".to_owned())
        }
    }

    #[cfg(feature = "live-mode")]
    struct FakeProbe(ProbeReport);

    #[cfg(feature = "live-mode")]
    impl ProbeRunner for FakeProbe {
        fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
            Ok(self.0.clone())
        }
    }

    /// Probe runner that records each spawn so a rejected hash can prove no
    /// process was started.
    #[cfg(feature = "live-mode")]
    struct CountingProbe {
        runs: RefCell<u32>,
    }

    #[cfg(feature = "live-mode")]
    impl ProbeRunner for CountingProbe {
        fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
            *self.runs.borrow_mut() += 1;
            Ok(clean_probe().0)
        }
    }

    /// Hashes the pinned value on the first probe read (preflight) and a
    /// mismatch on the second, which happens immediately before the spawn.
    #[cfg(feature = "live-mode")]
    struct ProbeFlipHasher {
        reads: RefCell<Vec<PathBuf>>,
    }

    #[cfg(feature = "live-mode")]
    impl FileHasher for ProbeFlipHasher {
        fn sha256_file(&self, path: &Path) -> Result<String, String> {
            let is_probe = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("probe.exe"));
            let mut reads = self.reads.borrow_mut();
            let seen = reads.iter().any(|seen| seen == path);
            reads.push(path.to_path_buf());
            if is_probe && seen {
                Ok(OTHER_HASH.to_owned())
            } else {
                Ok(HASH.to_owned())
            }
        }
    }

    #[cfg(feature = "live-mode")]
    struct SteppingClock {
        values: RefCell<VecDeque<u64>>,
    }

    #[cfg(feature = "live-mode")]
    impl TimeSource for SteppingClock {
        fn unix_ms(&self) -> u64 {
            self.values.borrow_mut().pop_front().unwrap_or(1)
        }
    }

    // A staging factory whose pending path is a directory: every checkpoint
    // write fails, but the lifecycle still has to run to completion.
    #[cfg(feature = "live-mode")]
    struct BlockedCheckpointStaging;

    #[cfg(feature = "live-mode")]
    impl StagingFactory for BlockedCheckpointStaging {
        fn open(
            &self,
            output: &Path,
            name: &str,
        ) -> Result<PathBuf, crate::evidence::EvidenceError> {
            let staging = PlainStaging.open(output, name)?;
            fs::create_dir(staging.join(EVIDENCE_PENDING_FILE))
                .map_err(|error| crate::evidence::EvidenceError::from(format!("{error}")))?;
            Ok(staging)
        }
    }

    #[cfg(feature = "live-mode")]
    struct PlainStaging;

    #[cfg(feature = "live-mode")]
    impl StagingFactory for PlainStaging {
        fn open(
            &self,
            output: &Path,
            name: &str,
        ) -> Result<PathBuf, crate::evidence::EvidenceError> {
            match fs::symlink_metadata(output) {
                Ok(_) => return Err(crate::evidence::EvidenceError::from("output exists")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(output).map_err(|error| {
                        crate::evidence::EvidenceError::from(format!("{error}"))
                    })?;
                }
                Err(error) => {
                    return Err(crate::evidence::EvidenceError::from(format!("{error}")));
                }
            }
            let staging = output.join(name);
            fs::create_dir(&staging)
                .map_err(|error| crate::evidence::EvidenceError::from(format!("{error}")))?;
            Ok(staging)
        }
    }

    fn input_tree() -> PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("adpi-window-input-{}-{unique}", std::process::id()));
        fs::create_dir_all(&dir).expect("input tree");
        for name in [
            "adpi-service.exe",
            "WinDivert.zip",
            "probe.exe",
            "adpi-cli.exe",
            "verify-windivert-package.ps1",
        ] {
            fs::write(dir.join(name), b"fake input").expect("fake input file");
        }
        // Preflight parses and validates the same three documents the CLI
        // install copies, so fixtures must be real shipped configs.
        fs::write(
            dir.join("service.toml"),
            include_str!("../../../config/service.toml"),
        )
        .expect("service config");
        fs::write(
            dir.join("domains.toml"),
            include_str!("../../../config/domains.toml"),
        )
        .expect("domains config");
        fs::write(
            dir.join("strategies.toml"),
            include_str!("../../../config/strategies.toml"),
        )
        .expect("strategies config");
        dir
    }

    fn spec(output: PathBuf) -> WindowSpec {
        let inputs = input_tree();
        WindowSpec {
            mode: Mode::Live,
            window_id: "window-9".to_owned(),
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            binary: inputs.join("adpi-service.exe"),
            binary_sha256: HASH.to_owned(),
            windivert_zip: inputs.join("WinDivert.zip"),
            windivert_zip_sha256: HASH.to_owned(),
            output_dir: output,
            probe: inputs.join("probe.exe"),
            probe_sha256: HASH.to_owned(),
            probe_args: vec![
                "--proto".to_owned(),
                "=https".to_owned(),
                "https://example.com".to_owned(),
            ],
            windivert_verifier: inputs.join("verify-windivert-package.ps1"),
            windivert_verifier_root: inputs.clone(),
            probe_timeout: Duration::from_secs(5),
            cli: inputs.join("adpi-cli.exe"),
            cli_sha256: HASH.to_owned(),
            command_timeout: Duration::from_secs(30),
            config_version: Some(4),
            filter_id: Some("filter-4".to_owned()),
            nonce: Some(NONCE.to_owned()),
        }
    }

    fn output_dir() -> PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("adpi-window-orch-{}-{unique}", std::process::id()))
    }

    #[test]
    fn unprotected_probe_blocks_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(false),
            &RejectProbeLocation,
            &NO_RECORD,
        )
        .expect_err("an operator-writable probe must block preflight");
        assert!(
            matches!(error, PreflightError::ProbeLocation(_)),
            "{error:?}"
        );
        assert!(!spec.output_dir.exists());
    }

    #[test]
    fn official_trust_anchor_is_checked_in_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(false),
            &RejectAnchor,
            &NO_RECORD,
        )
        .expect_err("the operator pin alone must not establish package trust");
        assert!(matches!(error, PreflightError::TrustAnchor(_)), "{error:?}");
    }

    #[test]
    fn invalid_install_config_blocks_preflight() {
        let spec = spec(output_dir());
        fs::write(
            spec.windivert_verifier_root.join("service.toml"),
            "this is not TOML",
        )
        .expect("corrupt config");
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(false),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("invalid configs must block preflight");
        assert!(
            matches!(error, PreflightError::InstallSource(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("cannot be loaded"), "{error}");
    }

    #[cfg(feature = "live-mode")]
    fn clean_probe() -> FakeProbe {
        FakeProbe(ProbeReport {
            exit_code: Some(0),
            timed_out: false,
            killed: false,
            leftover_processes_terminated: 0,
            active_processes_at_close: 0,
            total_processes: 1,
            wall_ms: 10,
        })
    }

    #[test]
    fn preflight_reports_elevation_without_requiring_it() {
        // Elevation is a reported input, not a readiness condition: the same
        // machine is ready with or without an elevated token, and the
        // document carries the observed value either way.
        for elevated in [false, true] {
            let spec = spec(output_dir());
            let elevation = FakeElevation(elevated);
            let report = run_preflight(
                &spec,
                &FixedHasher(HASH),
                &SequenceState::running(1),
                &ABSENT_STATE,
                &elevation,
                &AcceptVerifier,
                &NO_RECORD,
            )
            .expect("preflight");
            assert_eq!(report.elevated, elevated);
            assert!(report.ready, "{:?}", report.not_ready_reason);
            assert_eq!(report.windivert.state, WindivertState::Running);
            assert!(!report.pre_existing_install);
            let document = preflight_document(&spec, &report);
            assert_eq!(document["elevated"], elevated);
            assert_eq!(document["ready"], true);
            assert!(!spec.output_dir.exists());
        }
    }

    /// The preflight elevation input goes through the real read-only
    /// `CheckTokenMembership` port: the probe succeeds without admin rights
    /// and the document carries a real boolean. The value itself depends on
    /// the developer shell, so only the round-trip is asserted.
    #[cfg(windows)]
    #[test]
    fn preflight_uses_the_real_elevation_port() {
        let spec = spec(output_dir());
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &crate::elevation::TokenElevation,
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect("preflight");
        let document = preflight_document(&spec, &report);
        assert!(document["elevated"].is_boolean());
        assert_eq!(document["elevated"], report.elevated);
        assert!(!spec.output_dir.exists());
    }

    #[test]
    fn preflight_reports_a_present_install_record() {
        let spec = spec(output_dir());
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &WITH_RECORD,
        )
        .expect("preflight");
        assert!(report.pre_existing_install);
        assert!(!spec.output_dir.exists());
    }

    #[test]
    fn ready_preflight_reports_every_readiness_input() {
        let spec = spec(output_dir());
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect("preflight");
        assert!(report.ready);
        assert!(report.elevated);
        assert_eq!(report.not_ready_reason, None);
        assert!(!report.output_dir_exists);
        assert!(!report.install_root_exists);
        assert!(!report.data_root_exists);
        assert_eq!(report.adpi_service, WindivertState::Absent);
        // A foreign WinDivert driver is allowed: its config is journaled.
        assert_eq!(report.windivert.state, WindivertState::Running);

        let document = preflight_document(&spec, &report);
        assert_eq!(document["ready"], true);
        assert_eq!(document["elevated"], true);
        assert_eq!(document["pre_existing_install"], false);
        assert_eq!(document["output_dir_exists"], false);
        assert_eq!(document["install_root_exists"], false);
        assert_eq!(document["data_root_exists"], false);
        assert_eq!(document["windivert"], "running");
        assert_eq!(document["adpi_service"], "absent");
        assert!(document["not_ready_reason"].is_null());
    }

    #[test]
    fn not_ready_when_output_dir_already_exists() {
        let output = output_dir();
        std::fs::create_dir_all(&output).expect("pre-existing output directory");
        let spec = spec(output);
        // A missing token is not a readiness reason: the report stays
        // not-ready only for the output directory.
        let elevation = FakeElevation(false);
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &elevation,
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect("preflight");
        assert!(!report.ready);
        assert!(!report.elevated);
        assert!(report.output_dir_exists);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("output directory"), "{reason}");
        assert!(reason.contains("already exists"), "{reason}");
        assert!(!reason.contains("elevat"), "{reason}");
        let _ = std::fs::remove_dir_all(&spec.output_dir);
    }

    #[test]
    fn not_ready_when_install_record_already_exists() {
        let spec = spec(output_dir());
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &WITH_RECORD,
        )
        .expect("preflight");
        assert!(!report.ready);
        assert!(report.pre_existing_install);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("install record already exists"), "{reason}");
        let document = preflight_document(&spec, &report);
        assert_eq!(document["ready"], false);
        assert_eq!(document["pre_existing_install"], true);
    }

    #[test]
    fn not_ready_when_install_root_exists_without_install_record() {
        let spec = spec(output_dir());
        let roots = FakeRoots(InstallRoots {
            install_root_exists: true,
            ..InstallRoots::default()
        });
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &roots,
        )
        .expect("preflight");
        assert!(!report.ready);
        assert!(!report.pre_existing_install);
        assert!(report.install_root_exists);
        assert!(!report.data_root_exists);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("install root"), "{reason}");
        let document = preflight_document(&spec, &report);
        assert_eq!(document["ready"], false);
        assert_eq!(document["pre_existing_install"], false);
        assert_eq!(document["install_root_exists"], true);
    }

    #[test]
    fn not_ready_when_data_root_exists_without_install_record() {
        let spec = spec(output_dir());
        let roots = FakeRoots(InstallRoots {
            data_root_exists: true,
            ..InstallRoots::default()
        });
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &roots,
        )
        .expect("preflight");
        assert!(!report.ready);
        assert!(!report.pre_existing_install);
        assert!(report.data_root_exists);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("data root"), "{reason}");
        let document = preflight_document(&spec, &report);
        assert_eq!(document["data_root_exists"], true);
    }

    #[test]
    fn unreadable_product_root_blocks_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &FailingRoots,
        )
        .expect_err("root");
        assert!(matches!(error, PreflightError::Record(_)));
        assert!(error.to_string().contains("product root"));
    }

    #[test]
    fn missing_install_config_blocks_preflight() {
        for name in super::INSTALL_CONFIG_NAMES {
            let spec = spec(output_dir());
            fs::remove_file(spec.cli.parent().expect("cli dir").join(name)).expect("remove config");
            let error = run_preflight(
                &spec,
                &FixedHasher(HASH),
                &SequenceState::running(1),
                &ABSENT_STATE,
                &FakeElevation(true),
                &AcceptVerifier,
                &NO_RECORD,
            )
            .expect_err("missing config");
            assert!(
                matches!(error, PreflightError::InstallSource(_)),
                "{name}: {error:?}"
            );
            assert!(error.to_string().contains(name), "{name}: {error}");
            assert!(error.to_string().contains("missing"), "{name}: {error}");
        }
    }

    #[test]
    fn install_config_must_be_a_regular_file() {
        let spec = spec(output_dir());
        let path = spec.cli.parent().expect("cli dir").join("service.toml");
        fs::remove_file(&path).expect("remove config");
        fs::create_dir(&path).expect("directory config");
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("directory config");
        assert!(
            matches!(error, PreflightError::InstallSource(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("regular file"), "{error}");
        let _ = fs::remove_dir(&path);
    }

    #[cfg(windows)]
    #[test]
    fn install_config_symlink_is_rejected() {
        let spec = spec(output_dir());
        let dir = spec.cli.parent().expect("cli dir").to_path_buf();
        let link = dir.join("service.toml");
        fs::remove_file(&link).expect("remove config");
        if std::os::windows::fs::symlink_file(dir.join("domains.toml"), &link).is_err() {
            eprintln!("SKIP: symlink privilege unavailable");
            fs::write(&link, b"fake input").expect("restore config");
            return;
        }
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("symlink config");
        assert!(
            matches!(error, PreflightError::InstallSource(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("regular file"), "{error}");
        let _ = fs::remove_file(&link);
    }

    #[test]
    fn output_dir_point_of_use_path_is_checked_before_hashes() {
        // A UNC spelling is rejected without touching the filesystem, the
        // same way the live staging creation rejects it.
        let mut unc = spec(output_dir());
        unc.output_dir = PathBuf::from(r"\\nonexistent-host\share\adpi-window-out");
        let error = run_preflight(
            &unc,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("UNC output");
        assert!(matches!(error, PreflightError::Path(_)), "{error:?}");
        assert!(
            error.to_string().contains("window output directory"),
            "{error}"
        );
    }

    #[test]
    fn missing_output_parent_blocks_preflight() {
        let mut spec = spec(output_dir());
        spec.output_dir = output_dir().join("out");
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("missing parent");
        assert!(matches!(error, PreflightError::Path(_)), "{error:?}");
        assert!(error.to_string().contains("does not exist"), "{error}");
    }

    #[test]
    fn not_ready_when_adpi_service_is_present() {
        for state in [WindivertState::Running, WindivertState::NotRunning] {
            let spec = spec(output_dir());
            let adpi_state = SequenceState::from(vec![Ok(state)]);
            let report = run_preflight(
                &spec,
                &FixedHasher(HASH),
                &SequenceState::running(1),
                &adpi_state,
                &FakeElevation(true),
                &AcceptVerifier,
                &NO_RECORD,
            )
            .expect("preflight");
            assert!(!report.ready);
            assert_eq!(report.adpi_service, state);
            let reason = report.not_ready_reason.as_deref().expect("reason");
            assert!(reason.contains("AdaptiveDPI service"), "{reason}");
            assert!(reason.contains(state.as_str()), "{reason}");
            assert!(reason.contains("expected absent"), "{reason}");
        }
    }

    #[test]
    fn not_ready_reasons_are_accumulated() {
        let output = output_dir();
        std::fs::create_dir_all(&output).expect("pre-existing output directory");
        let spec = spec(output);
        let adpi_state = SequenceState::from(vec![Ok(WindivertState::Running)]);
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &adpi_state,
            &FakeElevation(true),
            &AcceptVerifier,
            &WITH_RECORD,
        )
        .expect("preflight");
        assert!(!report.ready);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("output directory"), "{reason}");
        assert!(reason.contains("install record"), "{reason}");
        assert!(reason.contains("AdaptiveDPI service"), "{reason}");
        assert!(reason.contains("; "), "reasons must be separated: {reason}");
        let _ = std::fs::remove_dir_all(&spec.output_dir);
    }

    #[test]
    fn unreadable_install_record_blocks_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &FailingRecord,
        )
        .expect_err("record");
        assert!(matches!(error, PreflightError::Record(_)));
        assert!(error.to_string().contains("install record"));
    }

    #[test]
    fn preflight_reports_a_hash_mismatch_before_touching_state() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(OTHER_HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("mismatch");
        match error {
            PreflightError::Mismatch { label, .. } => assert_eq!(label, "candidate binary"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn live_requires_elevation_before_any_side_effect() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = PanicHasher;
        let state = PanicState;
        let elevation = FakeElevation(false);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("elevation");
        assert_eq!(error, LiveError::ElevationRequired);
        assert!(!output.exists());
        assert!(cli.calls().is_empty());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn pass_publishes_final_evidence_after_cleanup() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        let final_path = outcome.final_path.expect("final");
        assert!(final_path.exists());
        assert!(final_path.ends_with(EVIDENCE_FINAL_FILE));
        assert!(!outcome.pending_path.exists());
        assert_eq!(outcome.evidence.transitions.len(), 5);
        // Four lifecycle commands plus the before/after status samples: every
        // status invocation is journaled as a repeatable `status` command.
        assert_eq!(outcome.evidence.counters.cli_commands, 6);
        assert_eq!(outcome.evidence.counters.cli_failures, 0);
        let steps: Vec<&str> = outcome
            .evidence
            .commands
            .iter()
            .map(|command| command.step.as_str())
            .collect();
        assert_eq!(
            steps,
            vec!["install", "start", "status", "status", "stop", "uninstall"]
        );
        assert!(outcome
            .evidence
            .commands
            .iter()
            .all(|command| command.exit_code == Some(0)));
        assert!(outcome.evidence.counters.total_processes >= 1);
        let install = outcome.evidence.install.as_ref().expect("install report");
        assert_eq!(install.install_root, "C:/x");
        assert_eq!(install.data_root, "C:/y");
        assert_eq!(install.state, "stopped");
        let before = outcome.evidence.status_before.as_ref().expect("before");
        let after = outcome.evidence.status_after.as_ref().expect("after");
        assert!(before.is_attached() && after.is_attached());
        assert_eq!(Some(before.config_version), outcome.evidence.config_version);
        assert_eq!(Some(after.config_version), outcome.evidence.config_version);
        assert_eq!(after.success, 10);
        assert_eq!(after.queue_drops, 1);
        assert!(outcome.staging_dir.exists());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn clock_step_backwards_keeps_evidence_timestamps_monotonic() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let clock = SteppingClock {
            // The clock steps backwards on every later read. Each timestamp
            // must clamp to the previous journal time, never regress.
            values: RefCell::new(
                vec![u64::MAX, u64::MAX - 5, u64::MAX - 10]
                    .into_iter()
                    .collect(),
            ),
        };
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &clock,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert_eq!(outcome.evidence.started_unix_ms, u64::MAX);
        assert!(outcome
            .evidence
            .transitions
            .windows(2)
            .all(|pair| pair[0].unix_ms <= pair[1].unix_ms));
        assert_eq!(outcome.evidence.finished_unix_ms, u64::MAX);
        let _ = fs::remove_dir_all(output);
    }

    /// A CLI runner that sabotages the pending evidence file at one step:
    /// the pending path is replaced by a directory, so every later checkpoint
    /// rewrite (and the final one) fails while the lifecycle still runs to
    /// completion. The sabotage point decides which checkpoints fail: at
    /// `Install` every post-install checkpoint fails, at `Uninstall` only the
    /// after-restore and final writes fail.
    #[cfg(feature = "live-mode")]
    struct SabotagingCli {
        inner: FakeCli,
        pending: PathBuf,
        sabotage_at: CliStep,
        sabotaged: RefCell<bool>,
    }

    #[cfg(feature = "live-mode")]
    impl SabotagingCli {
        fn calls(&self) -> Vec<CliStep> {
            self.inner.calls()
        }
    }

    #[cfg(feature = "live-mode")]
    impl CliRunner for SabotagingCli {
        fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
            if step == self.sabotage_at && !*self.sabotaged.borrow() {
                *self.sabotaged.borrow_mut() = true;
                let _ = fs::remove_file(&self.pending);
                let _ = fs::create_dir(&self.pending);
            }
            self.inner.run(step, timeout)
        }
    }

    #[cfg(feature = "live-mode")]
    fn sabotage_pending(spec: &WindowSpec) -> PathBuf {
        spec.output_dir
            .join(format!("{}-{}", spec.window_id, NONCE))
            .join(crate::evidence::EVIDENCE_PENDING_FILE)
    }

    /// The first checkpoint is fatal: a window with an unwritable journal
    /// must not reach any hash re-check, CLI call or state transition.
    #[cfg(feature = "live-mode")]
    #[test]
    fn initial_checkpoint_failure_aborts_before_any_side_effect() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = BlockedCheckpointStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("initial checkpoint must be fatal");
        assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
        assert!(error.to_string().contains("initial checkpoint"), "{error}");
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    /// A later checkpoint failure stays non-fatal: cleanup always runs and
    /// the collected checkpoint text fails the window instead of passing it.
    #[cfg(feature = "live-mode")]
    #[test]
    fn later_checkpoint_failure_does_not_skip_cleanup() {
        let output = output_dir();
        let spec = spec(output.clone());
        let pending = sabotage_pending(&spec);
        let cli = SabotagingCli {
            inner: FakeCli::ok(),
            pending,
            sabotage_at: CliStep::Install,
            sabotaged: RefCell::new(false),
        };
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live must finish cleanup");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("checkpoint 'after install'"), "{failure}");
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        assert_eq!(outcome.evidence.transitions.len(), 5);
        let _ = fs::remove_dir_all(output);
    }

    /// A failed final checkpoint is folded into the returned failure text:
    /// the window reports what journaling missed, not a publish refusal for
    /// "failed evidence".
    #[cfg(feature = "live-mode")]
    #[test]
    fn final_checkpoint_failure_is_folded_into_the_outcome() {
        let output = output_dir();
        let spec = spec(output.clone());
        let pending = sabotage_pending(&spec);
        let cli = SabotagingCli {
            inner: FakeCli::ok(),
            pending,
            sabotage_at: CliStep::Uninstall,
            sabotaged: RefCell::new(false),
        };
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live must finish cleanup");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("final checkpoint"), "{failure}");
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        let _ = fs::remove_dir_all(output);
    }

    /// A CLI runner that observes the pending document at each side effect.
    #[cfg(feature = "live-mode")]
    struct PendingObservingCli {
        inner: FakeCli,
        pending: PathBuf,
        labels: RefCell<Vec<String>>,
    }

    #[cfg(feature = "live-mode")]
    impl CliRunner for PendingObservingCli {
        fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
            let text = std::fs::read_to_string(&self.pending).expect("pending before side effect");
            let document: serde_json::Value = serde_json::from_str(&text).expect("pending JSON");
            self.labels
                .borrow_mut()
                .push(document["failure"].as_str().unwrap_or_default().to_owned());
            self.inner.run(step, timeout)
        }
    }

    /// A status sampler that also observes the pending document at each call.
    #[cfg(feature = "live-mode")]
    struct PendingObservingStatus {
        inner: FakeStatus,
        pending: PathBuf,
        labels: RefCell<Vec<String>>,
    }

    #[cfg(feature = "live-mode")]
    impl PendingObservingStatus {
        fn observe(&self) {
            let text = std::fs::read_to_string(&self.pending).expect("pending before status");
            let document: serde_json::Value = serde_json::from_str(&text).expect("pending JSON");
            self.labels
                .borrow_mut()
                .push(document["failure"].as_str().unwrap_or_default().to_owned());
        }
    }

    #[cfg(feature = "live-mode")]
    impl StatusSampler for PendingObservingStatus {
        fn poll_until_attached(
            &self,
            timeout: Duration,
            attempts: &mut Vec<StatusAttempt>,
        ) -> Result<StatusPoll, String> {
            self.observe();
            self.inner.poll_until_attached(timeout, attempts)
        }

        fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String> {
            self.observe();
            self.inner.sample_once(attempts)
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn pending_evidence_precedes_every_transition_and_only_rename_publishes() {
        let output = output_dir();
        let spec = spec(output);
        let pending = spec
            .output_dir
            .join(format!("{}-{}", spec.window_id, NONCE))
            .join(crate::evidence::EVIDENCE_PENDING_FILE);
        assert!(!spec.output_dir.exists());
        let cli = PendingObservingCli {
            inner: FakeCli::ok(),
            pending: pending.clone(),
            labels: RefCell::new(Vec::new()),
        };
        let state = SequenceState::running(5);
        let hasher = FixedHasher(HASH);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let probe = clean_probe();
        let status = PendingObservingStatus {
            inner: FakeStatus::attached(&spec),
            pending,
            labels: RefCell::new(Vec::new()),
        };
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        let labels = cli.labels.borrow();
        assert_eq!(labels.len(), 4, "{labels:?}");
        for (index, expected) in [
            "before the first side effect",
            "after install",
            "after status after probe",
            "after stop",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                labels[index].contains(expected),
                "label {index}: '{}' does not contain '{expected}'",
                labels[index]
            );
        }
        drop(labels);
        let status_labels = status.labels.borrow();
        assert_eq!(status_labels.len(), 2, "{status_labels:?}");
        assert!(
            status_labels[0].contains("after start"),
            "{status_labels:?}"
        );
        assert!(
            status_labels[1].contains("after probe"),
            "{status_labels:?}"
        );
        drop(status_labels);
        assert!(outcome.final_path.is_some());
        assert!(!outcome.pending_path.exists());
        assert!(outcome
            .final_path
            .as_ref()
            .is_some_and(|path| path.exists()));
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn clean_machine_passes_with_unchanged_absent_after_install() {
        // A clean machine has no WinDivert before the window; the install
        // never creates the driver service, so after_install must still be
        // Absent. Only the attached status after start proves Running.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        assert!(outcome.final_path.as_ref().expect("final").exists());
        assert_eq!(
            outcome.evidence.transitions[0].windivert,
            WindivertState::Absent
        );
        assert_eq!(
            outcome.evidence.transitions[1].windivert,
            WindivertState::Absent
        );
        assert_eq!(
            outcome.evidence.transitions[2].windivert,
            WindivertState::Running
        );
        assert!(outcome
            .evidence
            .status_before
            .as_ref()
            .expect("before")
            .is_attached());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn absent_baseline_with_a_verified_delete_passes() {
        DELETING_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        // A clean machine whose window-created service was verified and
        // deleted: the journal runs Absent -> Absent -> Running -> Absent ->
        // Absent and the restore record carries the Delete action.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &DELETING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert!(outcome.final_path.as_ref().expect("final").exists());
        assert_eq!(
            outcome.evidence.transitions[0].windivert,
            WindivertState::Absent
        );
        assert_eq!(
            outcome.evidence.transitions[2].windivert,
            WindivertState::Running
        );
        assert_eq!(
            outcome.evidence.transitions[4].windivert,
            WindivertState::Absent
        );
        let restore = outcome.evidence.restore.as_ref().expect("restore record");
        assert_eq!(restore.action, RestoreAction::Delete);
        assert_eq!(outcome.evidence.controller_manifest_commit, spec.commit);
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn pre_uninstall_restore_failure_is_not_erased_by_the_post_cleanup_noop() {
        CLEANUP_FAILING_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        // The pre-uninstall restore is the one that unloads the driver. If it
        // fails and the post-cleanup observation then sees the baseline, the
        // window must still fail rather than publish a pass.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &CLEANUP_FAILING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().unwrap_or_default();
        assert!(
            failure.contains("WinDivert cleanup restore failed"),
            "unexpected failure: {failure}"
        );
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn cleanup_restore_runs_before_uninstall() {
        UNINSTALL_SEEN.store(false, std::sync::atomic::Ordering::SeqCst);
        ORDER_RESTORE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = OrderWatchingCli {
            inner: FakeCli::ok(),
        };
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &ORDER_ASSERTING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert!(
            UNINSTALL_SEEN.load(std::sync::atomic::Ordering::SeqCst),
            "the window must still uninstall"
        );
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn a_failed_restore_with_a_matching_observation_fails_the_window() {
        FAILED_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &FAILED_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().unwrap_or_default();
        assert!(
            failure.contains("cleanup restore action 'failed'"),
            "unexpected failure: {failure}"
        );
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn controller_manifest_commit_mismatch_fails_before_any_side_effect() {
        // The manifest commit must equal the attested commit: a foreign
        // manifest refuses before staging, hashing or any CLI call.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        // Preflight must succeed so the run reaches the controller
        // attestation; the mismatch then refuses before any staging.
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let controller = WrongCommitController;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &controller,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("foreign manifest");
        assert!(
            matches!(error, LiveError::Evidence(_)),
            "unexpected {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains("does not match the reviewed commit"),
            "{error}"
        );
        assert!(!output.exists(), "no staging may be created");
        assert!(cli.calls().is_empty());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn filter_id_expectation_without_an_observed_value_fails_closed() {
        // The shipped status document carries no filter id: an operator
        // expectation must fail the window, never pass silently.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let mut before = matching_doc(&spec);
        before.filter_id = None;
        before.counters.insert("pipeline.direct".to_owned(), 9);
        before.counters.insert("pipeline.packets".to_owned(), 11);
        let mut after = before.clone();
        after.counters.insert("pipeline.direct".to_owned(), 14);
        after.counters.insert("pipeline.packets".to_owned(), 12);
        let status = FakeStatus::scripted(vec![Ok(before)], vec![Ok(after)]);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.expect("failure message");
        assert!(
            failure.contains("reports no filter id"),
            "unexpected failure: {failure}"
        );
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn foreign_running_baseline_passes_when_unchanged() {
        // A foreign Running baseline must be returned to Running: install
        // never touches the driver service, so after_install stays Running.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert!(outcome.final_path.as_ref().expect("final").exists());
        assert!(outcome
            .evidence
            .transitions
            .iter()
            .all(|entry| entry.windivert == WindivertState::Running));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn start_failure_keeps_pending_and_still_uninstalls() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::failing(CliStep::Start);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(4);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert!(outcome.pending_path.exists());
        assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
        assert_eq!(
            cli.calls(),
            vec![CliStep::Install, CliStep::Start, CliStep::Uninstall]
        );
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("start failed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn install_error_without_applied_change_does_not_uninstall() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::failing(CliStep::Install);
        COUNTING_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &COUNTING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert_eq!(cli.calls(), vec![CliStep::Install]);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("install failed"));
        assert_eq!(
            COUNTING_RESTORER_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the post-cleanup observation runs when the window never installed"
        );
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn start_timeout_still_stops_and_uninstalls() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::timeout_at(CliStep::Start);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(4);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("start failed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn already_installed_is_a_pre_window_blocker_without_uninstall() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::already_installed();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert_eq!(cli.calls(), vec![CliStep::Install]);
        assert!(outcome.final_path.is_none());
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("already_installed"));
        let record = &outcome.evidence.commands[0];
        assert_eq!(record.step, "install");
        assert_eq!(record.exit_code, Some(1));
        assert!(record.stdout.is_empty());
        assert!(record.stderr.contains("already_installed"));
        assert!(record.stderr.contains("\"code\""));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn ok_already_installed_report_also_blocks_uninstall() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok_but_already_installed();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert_eq!(cli.calls(), vec![CliStep::Install]);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("already_installed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn install_timeout_without_an_install_record_rolls_back() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::timeout_at(CliStep::Install);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("install failed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn install_timeout_with_an_install_record_skips_uninstall() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::timeout_at(CliStep::Install);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &WITH_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert_eq!(cli.calls(), vec![CliStep::Install]);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("pre-existing"), "{failure}");
        assert!(failure.contains("uninstall is skipped"), "{failure}");
        assert!(failure.contains("residue"), "{failure}");
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn status_never_attached_fails_the_window() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status =
            FakeStatus::scripted(vec![Err("fake status: pipeline down".to_owned())], vec![]);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("status polling failed"), "{failure}");
        assert!(outcome.evidence.status_before.is_none());
        // Even the failed poll leaves its attempt in the command journal.
        let status_records: Vec<&crate::evidence::CliCommandRecord> = outcome
            .evidence
            .commands
            .iter()
            .filter(|command| command.step == "status")
            .collect();
        assert_eq!(status_records.len(), 1);
        assert_eq!(status_records[0].exit_code, Some(1));
        assert_eq!(outcome.evidence.counters.cli_commands, 5);
        // A failed batch has no accepted sample, so it never counts toward
        // `cli_failures`; the window failure it produces already blocks a
        // pass on its own.
        assert_eq!(outcome.evidence.counters.cli_failures, 0);
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn status_poll_waits_for_attachment() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let mut waiting = matching_doc(&spec);
        waiting.pipeline = "control_only".to_owned();
        let attached = matching_doc(&spec);
        let mut after = matching_doc(&spec);
        after.counters.insert("pipeline.direct".to_owned(), 25);
        let status = FakeStatus::scripted(
            vec![Ok(waiting.clone()), Ok(waiting), Ok(attached)],
            vec![Ok(after)],
        );
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert!(outcome.final_path.as_ref().expect("final").exists());
        assert_eq!(*status.poll_calls.borrow(), 1);
        // Two unattached polls plus the attaching one, then the after-probe
        // sample: every attempt is journaled as a repeatable status command.
        let status_records = outcome
            .evidence
            .commands
            .iter()
            .filter(|command| command.step == "status")
            .count();
        assert_eq!(status_records, 4);
        assert_eq!(outcome.evidence.counters.cli_commands, 8);
        assert!(outcome
            .evidence
            .commands
            .iter()
            .filter(|command| command.step == "status")
            .all(|command| command.exit_code == Some(0)));
        let _ = fs::remove_dir_all(output);
    }

    /// A superseded non-zero status retry neither counts as a CLI failure
    /// nor blocks a pass: every attempt is journaled, but only the accepted
    /// (attached) sample gates the outcome.
    #[cfg(feature = "live-mode")]
    #[test]
    fn superseded_status_retry_does_not_block_pass() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let attached = matching_doc(&spec);
        let mut after = attached.clone();
        after.counters.insert("pipeline.direct".to_owned(), 25);
        let retry = StatusAttempt {
            exit_code: Some(1),
            wall_ms: 1,
            stdout: String::new(),
            stderr: "fake status: pipeline down".to_owned(),
        };
        let status = FakeStatus::scripted_raw(
            vec![(vec![retry, FakeStatus::attempt(&attached)], Ok(attached))],
            vec![Ok(after)],
        );
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert!(outcome.final_path.as_ref().expect("final").exists());
        // Four lifecycle commands plus the retry, the accepted poll sample
        // and the after-probe sample: every status attempt is journaled.
        assert_eq!(outcome.evidence.counters.cli_commands, 7);
        assert_eq!(outcome.evidence.counters.cli_failures, 0);
        let records: Vec<&crate::evidence::CliCommandRecord> = outcome
            .evidence
            .commands
            .iter()
            .filter(|command| command.step == "status")
            .collect();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].exit_code, Some(1));
        assert_eq!(records[1].exit_code, Some(0));
        assert_eq!(records[2].exit_code, Some(0));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn status_mismatch_with_run_inputs_fails_closed() {
        #[allow(clippy::type_complexity)]
        let cases: Vec<(&str, Box<dyn Fn(&WindowSpec) -> StatusSnapshot>, &str)> = vec![
            (
                "config version",
                Box::new(|spec: &WindowSpec| {
                    let mut document = matching_doc(spec);
                    document.config_version += 1;
                    document
                }),
                "config version",
            ),
            (
                "service name",
                Box::new(|spec: &WindowSpec| {
                    let mut document = matching_doc(spec);
                    document.service = "Other".to_owned();
                    document
                }),
                "expected 'AdaptiveDPI'",
            ),
        ];
        for (label, mismatch, needle) in cases {
            let output = output_dir();
            let spec = spec(output.clone());
            let cli = FakeCli::ok();
            let probe = clean_probe();
            let hasher = FixedHasher(HASH);
            let state = SequenceState::from(vec![
                Ok(WindivertState::Absent),
                Ok(WindivertState::Absent),
                Ok(WindivertState::Running),
                Ok(WindivertState::NotRunning),
                Ok(WindivertState::Absent),
            ]);
            let elevation = FakeElevation(true);
            let staging = PlainStaging;
            let verifier = AcceptVerifier;
            let status = FakeStatus::scripted(vec![Ok(mismatch(&spec))], vec![]);
            let ports = Ports {
                hasher: &hasher,
                state: &state,
                adpi_state: &ABSENT_STATE,
                elevation: &elevation,
                verifier: &verifier,
                cli: &cli,
                probe: &probe,
                status: &status,
                restore: &RESTORER,
                record: &NO_RECORD,
                clock: &WALL_CLOCK,
                staging: &staging,
                controller: &STUB_CONTROLLER,
            };
            let outcome = run_live(&spec, &ports, NONCE).expect("live");
            assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{label}");
            assert!(outcome.final_path.is_none(), "{label}");
            let failure = outcome.evidence.failure.as_deref().expect("failure");
            assert!(failure.contains(needle), "{label}: {failure}");
            let _ = fs::remove_dir_all(output);
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn stop_failure_still_uninstalls() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::failing(CliStep::Stop);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("stop failed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn uninstall_failure_fails_the_window() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::failing(CliStep::Uninstall);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert_eq!(
            cli.calls(),
            vec![
                CliStep::Install,
                CliStep::Start,
                CliStep::Stop,
                CliStep::Uninstall
            ]
        );
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("uninstall failed"));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn probe_nonzero_exit_fails_and_skips_after_status() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = FakeProbe(ProbeReport {
            exit_code: Some(1),
            timed_out: false,
            killed: false,
            leftover_processes_terminated: 0,
            active_processes_at_close: 0,
            total_processes: 1,
            wall_ms: 20,
        });
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("probe exited with code 1"), "{failure}");
        assert!(outcome.evidence.status_before.is_some());
        assert!(outcome.evidence.status_after.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn probe_failure_and_restore_refusal_are_both_reported() {
        // Cleanup always runs after a failed probe. A restore refusal must
        // not be masked by the earlier failure: the operator needs both the
        // probe result and the WinDivert journal to recover safely.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = FakeProbe(ProbeReport {
            exit_code: Some(1),
            timed_out: false,
            killed: false,
            leftover_processes_terminated: 0,
            active_processes_at_close: 0,
            total_processes: 1,
            wall_ms: 20,
        });
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &REFUSING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("probe exited with code 1"), "{failure}");
        assert!(
            failure.contains("did not return the journaled observation"),
            "{failure}"
        );
        assert!(failure.contains("; "), "failures must be joined: {failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn inputs_are_rehashed_before_first_use() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = CountingHasher {
            reads: RefCell::new(Vec::new()),
        };
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("pre-use hash check failed"), "{failure}");
        assert!(failure.contains("CLI binary"), "{failure}");
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn windivert_zip_is_rehashed_before_install() {
        // The ZIP passes preflight but is swapped before the install that
        // consumes it: the pre-use re-hash must fail closed with no CLI call.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = ZipFlipHasher {
            reads: RefCell::new(Vec::new()),
        };
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("pre-use hash check failed"), "{failure}");
        assert!(failure.contains("WinDivert ZIP"), "{failure}");
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn probe_flipped_after_the_status_poll_is_rejected() {
        // The poll can consume the whole command timeout. A probe swapped
        // after that poll must be re-hashed immediately before the spawn, and
        // no process may run.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = CountingProbe {
            runs: RefCell::new(0),
        };
        let hasher = ProbeFlipHasher {
            reads: RefCell::new(Vec::new()),
        };
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("pre-use hash check failed"), "{failure}");
        assert!(failure.contains("probe binary"), "{failure}");
        assert_eq!(*probe.runs.borrow(), 0, "no probe may be spawned");
        assert_eq!(*status.poll_calls.borrow(), 1, "the status poll ran first");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn paused_or_unapplied_status_fails_the_window() {
        for field in ["paused", "unapplied"] {
            let output = output_dir();
            let spec = spec(output.clone());
            let mut document = matching_doc(&spec);
            if field == "paused" {
                document.state = "paused".to_owned();
            } else {
                document.applied = false;
            }
            let status = FakeStatus::scripted(vec![Ok(document)], vec![Ok(matching_doc(&spec))]);
            let cli = FakeCli::ok();
            let probe = clean_probe();
            let state = SequenceState::running(3);
            let elevation = FakeElevation(true);
            let staging = PlainStaging;
            let verifier = AcceptVerifier;
            let ports = Ports {
                hasher: &FixedHasher(HASH),
                state: &state,
                adpi_state: &ABSENT_STATE,
                elevation: &elevation,
                verifier: &verifier,
                cli: &cli,
                probe: &probe,
                status: &status,
                restore: &RESTORER,
                record: &NO_RECORD,
                clock: &WALL_CLOCK,
                staging: &staging,
                controller: &STUB_CONTROLLER,
            };
            let outcome = run_live(&spec, &ports, NONCE).expect("live");
            assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{field}");
            let failure = outcome.evidence.failure.as_deref().expect("failure");
            // A non-ready document never satisfies the poll, so the window
            // fails in the polling phase carrying the last poll reason.
            assert!(failure.contains("status polling failed"), "{failure}");
            let reason = if field == "paused" {
                "service state is 'paused'"
            } else {
                "applied=false"
            };
            assert!(failure.contains(reason), "{failure}");
            assert!(outcome.final_path.is_none());
            let _ = fs::remove_dir_all(output);
        }
    }

    #[test]
    fn verifier_root_must_be_the_cli_directory() {
        let foreign = std::env::temp_dir().join(format!(
            "adpi-window-foreign-root-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&foreign).expect("foreign root");
        let mut spec = spec(output_dir());
        spec.windivert_verifier_root = foreign.clone();
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("foreign root");
        assert!(matches!(error, PreflightError::Verifier(_)));
        assert!(error.to_string().contains("CLI's own directory"));
        let _ = fs::remove_dir_all(foreign);
    }

    #[test]
    fn install_source_must_be_the_cli_service_binary() {
        let mut spec = spec(output_dir());
        let foreign = spec.binary.with_file_name("other-binary.exe");
        fs::write(&foreign, b"fake input").expect("foreign binary");
        spec.binary = foreign.clone();
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("wrong install source");
        assert!(matches!(error, PreflightError::InstallSource(_)));
        assert!(error.to_string().contains("adpi-service.exe"));
        let _ = fs::remove_file(foreign);
    }

    #[test]
    fn validated_install_paths_returns_canonical_inputs() {
        let spec = spec(output_dir());
        let paths = validated_install_paths(&spec).expect("valid install inputs");
        assert_eq!(
            paths.binary,
            fs::canonicalize(&spec.binary).expect("canonical")
        );
        assert_eq!(
            paths.verifier,
            fs::canonicalize(&spec.windivert_verifier).expect("canonical")
        );
        assert_eq!(
            paths.cli_dir,
            fs::canonicalize(spec.cli.parent().unwrap()).expect("canonical")
        );
    }

    #[test]
    fn verifier_script_may_live_anywhere_under_the_cli_directory() {
        let spec = spec(output_dir());
        let scripts = spec.cli.parent().expect("cli dir").join("scripts");
        fs::create_dir(&scripts).expect("scripts dir");
        let script = scripts.join("verify-windivert-package.ps1");
        fs::write(&script, b"fake verifier").expect("verifier");
        let mut moved = spec.clone();
        moved.windivert_verifier = script.clone();
        let paths = validated_install_paths(&moved).expect("nested verifier");
        assert_eq!(
            paths.verifier,
            fs::canonicalize(&script).expect("canonical")
        );
    }

    #[test]
    fn verifier_script_outside_the_cli_directory_is_rejected() {
        let mut spec = spec(output_dir());
        let sibling = spec
            .cli
            .parent()
            .expect("cli dir")
            .parent()
            .expect("parent")
            .join("verify-windivert-package.ps1");
        fs::write(&sibling, b"fake verifier").expect("verifier");
        spec.windivert_verifier = sibling.clone();
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("sibling verifier");
        assert!(matches!(error, PreflightError::Verifier(_)));
        assert!(error.to_string().contains("under the CLI directory"));
        let _ = fs::remove_file(sibling);
    }

    #[cfg(windows)]
    #[test]
    fn verifier_symlink_is_rejected_by_the_real_validator() {
        // The real Task 15 validator must reject a reparse-pointed script
        // even when every other check would pass; creating a symlink needs
        // a privilege the test may not have, so that case skips loudly.
        let dir = input_tree();
        let target = dir.join("verify-windivert-package.ps1");
        let link = dir.join("link-verify.ps1");
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            eprintln!("SKIP: symlink privilege unavailable");
            return;
        }
        let error = adpi_win::installer_windows::validate_verifier_script_object(&link, &dir)
            .expect_err("symlink verifier must be rejected");
        let message = error.to_string();
        assert!(
            message.contains("reparse point") || message.contains("regular file"),
            "unexpected validator rejection: {error}"
        );
        let _ = fs::remove_file(link);
    }

    #[test]
    fn verifier_script_must_be_a_regular_file() {
        let spec = spec(output_dir());
        let scripts = spec.cli.parent().expect("cli dir").join("scripts");
        fs::create_dir(&scripts).expect("scripts dir");
        let mut directory = spec.clone();
        directory.windivert_verifier = scripts;
        let error = validated_install_paths(&directory).expect_err("directory verifier");
        assert!(matches!(error, PreflightError::Verifier(_)));
        assert!(error.to_string().contains("regular file"));
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn after_install_is_compared_with_the_pre_window_baseline() {
        // The install never creates or starts the driver service, so after
        // install the SCM state must be unchanged from the pre-window
        // baseline: Absent, NotRunning and Running baselines each fail when
        // the observed state differs.
        for baseline in [
            WindivertState::Absent,
            WindivertState::NotRunning,
            WindivertState::Running,
        ] {
            let observed = if baseline == WindivertState::Running {
                WindivertState::NotRunning
            } else {
                WindivertState::Running
            };
            let output = output_dir();
            let spec = spec(output.clone());
            let cli = FakeCli::ok();
            let probe = clean_probe();
            let hasher = FixedHasher(HASH);
            let state =
                SequenceState::from(vec![Ok(baseline), Ok(observed), Ok(baseline), Ok(baseline)]);
            let elevation = FakeElevation(true);
            let staging = PlainStaging;
            let verifier = AcceptVerifier;
            let status = FakeStatus::attached(&spec);
            let ports = Ports {
                hasher: &hasher,
                state: &state,
                adpi_state: &ABSENT_STATE,
                elevation: &elevation,
                verifier: &verifier,
                cli: &cli,
                probe: &probe,
                status: &status,
                restore: &RESTORER,
                record: &NO_RECORD,
                clock: &WALL_CLOCK,
                staging: &staging,
                controller: &STUB_CONTROLLER,
            };
            let outcome = run_live(&spec, &ports, NONCE).expect("live");
            assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{baseline}");
            let failure = outcome.evidence.failure.as_deref().expect("failure");
            assert!(
                failure.contains("unchanged pre-window baseline"),
                "{baseline}: {failure}"
            );
            // Exit 0 counts as applied even though the install never
            // materialized the observed state, so rollback still runs.
            assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
            let _ = fs::remove_dir_all(output);
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn after_start_requires_running_windivert() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Running),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("must be running"));
        let _ = fs::remove_dir_all(output);
    }

    #[test]
    fn rejected_verifier_blocks_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &RejectVerifier,
            &NO_RECORD,
        )
        .expect_err("verifier");
        assert!(matches!(error, PreflightError::Verifier(_)));
        assert!(error.to_string().contains("untrusted"));
    }

    #[test]
    fn install_report_parse_rejects_garbage() {
        assert!(super::parse_install_report("not json").is_err());
        assert!(super::parse_install_report("{\"status\":\"error\"}").is_err());
        assert!(super::parse_install_report(INSTALL_JSON).is_ok());
        // The install contract pins a stopped service: a report that claims
        // the service is running (or names any other state) is not an install
        // report this window may carry into evidence.
        for state in ["running", "start_pending", "paused", ""] {
            let document = serde_json::json!({
                "status": "installed",
                "install_root": "C:/x",
                "data_root": "C:/y",
                "state": state,
            })
            .to_string();
            assert!(
                super::parse_install_report(&document).is_err(),
                "state {state:?} must be refused"
            );
        }
        for state in ["stopped", "installed", "STOPPED"] {
            let document = serde_json::json!({
                "status": "installed",
                "install_root": "C:/x",
                "data_root": "C:/y",
                "state": state,
            })
            .to_string();
            assert!(
                super::parse_install_report(&document).is_ok(),
                "state {state:?} must be accepted"
            );
        }
        assert!(super::parse_install_report(
            "{\"status\":\"installed\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"state\":\"caf\u{e9}\"}"
        )
        .is_err());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn corrupt_install_report_fails_closed() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::corrupt_install_report();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("install report failed"));
        // CLI exit 0 counts as applied even without a parsable report.
        assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn probe_timeout_fails_and_never_publishes() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = FakeProbe(ProbeReport {
            exit_code: Some(1),
            timed_out: true,
            killed: true,
            leftover_processes_terminated: 0,
            active_processes_at_close: 0,
            total_processes: 1,
            wall_ms: 5000,
        });
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.evidence.counters.probe_timed_out);
        assert!(outcome.evidence.counters.probe_killed);
        assert!(outcome.pending_path.exists());
        assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn changed_windivert_state_blocks_pass() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let states = SequenceState::from(vec![
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
        ]);
        let hasher = FixedHasher(HASH);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &states,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &REFUSING_RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(
            failure.contains("did not return the journaled observation"),
            "{failure}"
        );
        assert!(failure.contains("journal: pre_window=running"), "{failure}");
        assert!(failure.contains("restore=absent"), "{failure}");
        assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn evidence_is_ascii_and_binds_the_nonce() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        let evidence_path = outcome.final_path.as_ref().expect("final evidence");
        let text = fs::read_to_string(evidence_path).expect("final");
        assert!(text.is_ascii());
        assert!(text.contains(NONCE));
        assert!(text.contains("\"commit\""));
        assert!(text.contains("\"filter_id\""));
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn existing_output_directory_fails_before_any_cli_call() {
        let output = output_dir();
        fs::create_dir(&output).expect("pre-existing output");
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("existing output");
        assert!(matches!(
            error,
            LiveError::Preflight(PreflightError::NotReady(_))
        ));
        assert!(error.to_string().contains("output directory"));
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn observed_config_version_is_bound_and_operator_expectation_is_gated() {
        // No operator expectation: the accepted status document supplies the
        // evidence binding and the window passes.
        let output = output_dir();
        let mut window_spec = spec(output.clone());
        window_spec.config_version = None;
        window_spec.filter_id = None;
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let mut document = matching_doc(&window_spec);
        document.config_version = 9;
        let mut after = document.clone();
        after.counters.insert("pipeline.direct".to_owned(), 14);
        let status = FakeStatus::scripted(vec![Ok(document)], vec![Ok(after)]);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&window_spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        assert_eq!(outcome.evidence.config_version, Some(9));
        assert_eq!(outcome.evidence.filter_id, None);
        let _ = fs::remove_dir_all(output);

        // An operator expectation that disagrees with the observed document
        // fails closed instead of being ignored.
        let output = output_dir();
        let window_spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let mut document = matching_doc(&window_spec);
        document.config_version = 9;
        let status = FakeStatus::scripted(vec![Ok(document)], Vec::new());
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&window_spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("operator expectation 4"), "{failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn a_stopped_foreign_service_is_started_from_the_journal() {
        // The window's stop unloads the foreign driver; the restorer starts
        // it again and the restored observation matches the journal.
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        struct StartingRestorer;
        impl StateRestorer for StartingRestorer {
            fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
                let mut before = baseline.clone();
                before.state = WindivertState::NotRunning;
                Ok(RestoreOutcome {
                    service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                    action: RestoreAction::Start,
                    before,
                    after: baseline.clone(),
                    attempts: 2,
                    error: None,
                })
            }
        }
        let restore = StartingRestorer;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &restore,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        let record = outcome.evidence.restore.as_ref().expect("restore record");
        assert_eq!(record.action, RestoreAction::Start);
        assert_eq!(record.attempts, 2);
        assert_eq!(
            outcome.evidence.transitions[3].windivert,
            WindivertState::NotRunning
        );
        assert_eq!(
            outcome.evidence.transitions[4].windivert,
            WindivertState::Running
        );
        assert!(outcome.final_path.is_some());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn lifecycle_reports_are_checked_against_the_real_cli_contract() {
        assert!(super::verify_state_document(
            "{\"status\":\"ok\",\"state\":\"running\"}",
            CliStep::Start,
            "running"
        )
        .is_ok());
        assert!(super::verify_state_document(
            "{\"status\":\"ok\",\"state\":\"stopped\"}",
            CliStep::Start,
            "running"
        )
        .is_err());
        assert!(super::verify_state_document("", CliStep::Stop, "stopped").is_err());
        assert!(super::verify_state_document(
            "{\"status\":\"error\",\"code\":\"start_timeout\"}",
            CliStep::Start,
            "running"
        )
        .is_err());
        assert!(super::verify_uninstall_document(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
        )
        .is_ok());
        assert!(super::verify_uninstall_document(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\"}"
        )
        .is_err());
        // The real error document is recognized by its stable code, and the
        // failure text carries it without parsing the message.
        assert_eq!(
            super::cli_error_code_suffix(
                "{\"status\":\"error\",\"code\":\"already_installed\",\"message\":\"x\"}"
            ),
            " (already_installed)"
        );
    }

    #[cfg(feature = "live-mode")]
    struct ResiduePresent;

    #[cfg(feature = "live-mode")]
    impl InstallRecordCheck for ResiduePresent {
        fn is_installed(&self) -> Result<bool, String> {
            Ok(true)
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Ok(InstallRoots {
                install_root_exists: true,
                data_root_exists: true,
            })
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Ok(ResidualEntries {
                install_entries: vec!["foreign.dll".to_owned()],
                data_entries: vec!["install.json".to_owned()],
            })
        }
    }

    #[cfg(feature = "live-mode")]
    struct ResidueEntriesPresent {
        install_entries: Vec<String>,
        data_entries: Vec<String>,
    }

    #[cfg(feature = "live-mode")]
    impl InstallRecordCheck for ResidueEntriesPresent {
        fn is_installed(&self) -> Result<bool, String> {
            Ok(true)
        }

        fn inspect_roots(&self) -> Result<InstallRoots, String> {
            Ok(InstallRoots {
                install_root_exists: true,
                data_root_exists: true,
            })
        }

        fn residual_entries(&self) -> Result<ResidualEntries, String> {
            Ok(ResidualEntries {
                install_entries: self.install_entries.clone(),
                data_entries: self.data_entries.clone(),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    struct WrongCliController;

    #[cfg(feature = "live-mode")]
    impl ControllerSource for WrongCliController {
        fn identity(&self) -> Result<ControllerIdentity, String> {
            Ok(ControllerIdentity {
                path: r"C:\Staging\adpi-window.exe".to_owned(),
                sha256: HASH.to_owned(),
                manifest_sha256: OTHER_HASH.to_owned(),
                manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                manifest_cli_sha256: OTHER_HASH.to_owned(),
                manifest_binary_sha256: HASH.to_owned(),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    struct WrongBinaryController;

    #[cfg(feature = "live-mode")]
    impl ControllerSource for WrongBinaryController {
        fn identity(&self) -> Result<ControllerIdentity, String> {
            Ok(ControllerIdentity {
                path: r"C:\Staging\adpi-window.exe".to_owned(),
                sha256: HASH.to_owned(),
                manifest_sha256: OTHER_HASH.to_owned(),
                manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                manifest_cli_sha256: HASH.to_owned(),
                manifest_binary_sha256: OTHER_HASH.to_owned(),
            })
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_residue_absent_is_observed_and_passes() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
        assert!(!cleanup.record_present);
        assert!(!cleanup.install_root_exists);
        assert!(!cleanup.data_root_exists);
        assert_eq!(cleanup.adpi_state, WindivertState::Absent);
        assert!(cleanup.preserved_files.is_empty());
        assert!(outcome.final_path.is_some());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_residue_present_fails_closed() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &ResiduePresent,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("residue"), "{failure}");
        let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
        assert!(cleanup.record_present);
        assert!(cleanup.install_root_exists);
        assert!(cleanup.preserved_files.is_empty());
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_preserved_files_explain_every_residue() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::preserving(vec!["foreign.dll".to_owned()]);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &ResiduePresent,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Pass);
        let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
        assert_eq!(cleanup.preserved_files, vec!["foreign.dll".to_owned()]);
        assert!(cleanup.install_root_exists && cleanup.record_present);
        assert!(cleanup.data_root_exists);
        assert_eq!(cleanup.adpi_state, WindivertState::Absent);
        assert!(outcome.final_path.is_some());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_preserved_files_do_not_excuse_unexplained_residue() {
        // A preserved name is not a wildcard: the install record alone, an
        // absolute or traversal entry, and a missing record for a present
        // entry all fail closed.
        let output = output_dir();
        let spec = spec(output.clone());
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let cases: [(&str, Vec<String>, &dyn InstallRecordCheck); 3] = [
            ("record only", vec!["foreign.dll".to_owned()], &WITH_RECORD),
            (
                "absolute entry",
                vec!["C:\\payload\\foreign.dll".to_owned()],
                &ResiduePresent,
            ),
            (
                "traversal entry",
                vec!["payload/../foreign.dll".to_owned()],
                &ResiduePresent,
            ),
        ];
        for (label, preserved, record) in cases {
            let cli = FakeCli::preserving(preserved);
            let state = SequenceState::running(5);
            let status = FakeStatus::attached(&spec);
            let ports = Ports {
                hasher: &hasher,
                state: &state,
                adpi_state: &ABSENT_STATE,
                elevation: &elevation,
                verifier: &verifier,
                cli: &cli,
                probe: &probe,
                status: &status,
                restore: &RESTORER,
                record,
                clock: &WALL_CLOCK,
                staging: &staging,
                controller: &STUB_CONTROLLER,
            };
            let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
            assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{label} must fail");
            let failure = outcome.evidence.failure.as_deref().expect("failure");
            assert!(
                failure.contains("post-cleanup residue check failed"),
                "{label}: {failure}"
            );
            assert!(failure.contains("journal:"), "{label}: {failure}");
            assert!(outcome.final_path.is_none(), "{label}");
            let _ = fs::remove_dir_all(&output);
        }
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_residue_reconciliation_requires_exact_subset() {
        // Extra residual files fail even when the preserved entry itself is
        // observed.
        let output = output_dir();
        let spec1 = spec(output.clone());
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec1);
        let record = ResidueEntriesPresent {
            install_entries: vec!["foreign.dll".to_owned(), "extra.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        };
        let cli = FakeCli::preserving(vec!["foreign.dll".to_owned()]);
        let state = SequenceState::running(5);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &record,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec1, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("not in preserved_files"), "{failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(&output);

        // A preserved entry missing from disk fails even when every observed
        // entry is allowed.
        let output2 = output_dir();
        let spec2 = spec(output2.clone());
        let record2 = ResidueEntriesPresent {
            install_entries: vec!["foreign.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        };
        let cli2 = FakeCli::preserving(vec!["foreign.dll".to_owned(), "other.dll".to_owned()]);
        let state2 = SequenceState::running(5);
        let status2 = FakeStatus::attached(&spec2);
        let ports2 = Ports {
            hasher: &hasher,
            state: &state2,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli2,
            probe: &probe,
            status: &status2,
            restore: &RESTORER,
            record: &record2,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec2, &ports2, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains("was not observed"), "{failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(&output2);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn post_cleanup_registered_service_fails_closed() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(5);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        // Preflight accepts the absent service; the post-cleanup re-read then
        // sees a service that uninstall should have removed.
        let adpi_state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::NotRunning),
        ]);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &adpi_state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(
            failure.contains("AdaptiveDPI service is 'not_running'"),
            "{failure}"
        );
        assert!(failure.contains("expected absent"), "{failure}");
        assert!(failure.contains("journal:"), "{failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn package_manifest_cli_mismatch_fails_before_any_side_effect() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let controller = WrongCliController;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &controller,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("cli mismatch");
        assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
        assert!(error.to_string().contains("cli_sha256"), "{error}");
        assert!(!output.exists());
        assert!(cli.calls().is_empty());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn package_manifest_binary_mismatch_fails_before_any_side_effect() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let controller = WrongBinaryController;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &controller,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("binary mismatch");
        assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
        assert!(error.to_string().contains("binary_sha256"), "{error}");
        assert!(!output.exists());
        assert!(cli.calls().is_empty());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn run_live_rejects_a_non_live_mode() {
        let output = output_dir();
        let mut dry_spec = spec(output.clone());
        dry_spec.mode = Mode::DryRun;
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&dry_spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let error = run_live(&dry_spec, &ports, NONCE).expect_err("mode");
        assert!(matches!(error, LiveError::LiveDisabled(_)), "{error:?}");
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn uninstall_report_preserved_files_are_parsed() {
        assert_eq!(
            super::parse_uninstall_report(
                "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
            )
            .expect("no preserved"),
            Vec::<String>::new()
        );
        assert_eq!(
            super::parse_uninstall_report(
                "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"preserved_files\":[\"WinDivert64.sys\"]}"
            )
            .expect("preserved"),
            vec!["WinDivert64.sys".to_owned()]
        );
        assert!(super::parse_uninstall_report(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"preserved_files\":[\"\"]}"
        )
        .is_err());
        assert!(super::parse_uninstall_report(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\"}"
        )
        .is_err());
    }

    #[cfg(feature = "live-mode")]
    #[test]
    fn invalid_nonce_fails_before_staging() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = PanicHasher;
        let state = SequenceState::running(1);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let error = run_live(&spec, &ports, "xyz").expect_err("nonce");
        assert!(matches!(error, LiveError::Evidence(_)));
        assert!(!output.exists());
    }
}
