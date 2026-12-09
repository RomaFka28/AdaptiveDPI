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
    /// install (timed out, or failed after leaving residue) must not
    /// uninstall: the service may be pre-existing and must never be
    /// removed by this window.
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
    // installation existed before the window, so an uncertain install
    // (timed out, or failed with residue this attempt created) may roll
    // back. A present record may be pre-existing and must never be removed
    // by this window's cleanup. The WinDivert SCM state cannot answer
    // this: it is name-keyed on the foreign driver.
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
                } else if step.timed_out {
                    // Only a missing install record allows rollback of an
                    // uncertain install; a present record may be pre-existing,
                    // and a timeout must not delete it.
                    install_uncertain = !pre_existing_install;
                    if pre_existing_install {
                        set_failure(
                            &mut failure,
                            "install timed out and the install record shows a pre-existing installation; uninstall is skipped, inspect residue manually",
                        );
                    } else {
                        set_failure(&mut failure, format!("install failed: {}", step.message));
                    }
                } else if pre_existing_install {
                    // The install record existed before this window, so
                    // anything on disk may be pre-existing: never uninstall.
                    set_failure(
                        &mut failure,
                        format!(
                            "install failed: {}; the install record shows a pre-existing installation; uninstall is skipped, inspect residue manually",
                            step.message
                        ),
                    );
                } else {
                    // A non-timeout failure usually means nothing was
                    // installed, but a failure part-way through can leave
                    // the service or the product roots behind. Inspect
                    // what actually appeared instead of trusting the exit
                    // alone: roll back only residue this attempt created
                    // (post-install state that was absent at preflight).
                    // When the state cannot be determined, fail closed and
                    // skip the uninstall rather than risk removing an
                    // install this window did not create.
                    match install_attempt_left_residue(ports.record, ports.adpi_state, &preflight) {
                        Ok(true) => {
                            install_uncertain = true;
                            set_failure(
                                &mut failure,
                                format!(
                                    "install failed: {}; residue left by this attempt will be rolled back",
                                    step.message
                                ),
                            );
                        }
                        Ok(false) => {
                            set_failure(&mut failure, format!("install failed: {}", step.message))
                        }
                        Err(message) => set_failure(
                            &mut failure,
                            format!(
                                "install failed: {}; post-install residue cannot be determined ({}); uninstall is skipped, inspect residue manually",
                                step.message, message
                            ),
                        ),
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
    if sample.fatal {
        return Some(format!("{label} reports a fatal pipeline"));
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

/// Tells whether a failed install attempt left residue behind.
///
/// The post-install observation (AdaptiveDPI service registration, install
/// record and both product roots) is compared with the preflight baseline:
/// only state that was absent before the window and present now counts as
/// residue created by this attempt. Anything already present at preflight
/// may be pre-existing and never counts.
///
/// # Errors
///
/// Returns an ASCII message when any part of the post-install state cannot
/// be determined; the caller fails closed and skips the rollback uninstall.
fn install_attempt_left_residue(
    record: &dyn InstallRecordCheck,
    adpi_state: &dyn StateReader,
    before: &PreflightReport,
) -> Result<bool, String> {
    let service = adpi_state
        .read()
        .map_err(|message| {
            sanitize(&format!(
                "the AdaptiveDPI service cannot be inspected: {message}"
            ))
        })?
        .state;
    let record_present = record.is_installed().map_err(|message| {
        sanitize(&format!(
            "the install record cannot be inspected: {message}"
        ))
    })?;
    let roots = record.inspect_roots().map_err(|message| {
        sanitize(&format!("the product roots cannot be inspected: {message}"))
    })?;
    Ok(
        (service != WindivertState::Absent && before.adpi_service == WindivertState::Absent)
            || (record_present && !before.pre_existing_install)
            || (roots.install_root_exists && !before.install_root_exists)
            || (roots.data_root_exists && !before.data_root_exists),
    )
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
mod tests;
