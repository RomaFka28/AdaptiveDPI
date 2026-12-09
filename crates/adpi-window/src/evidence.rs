//! Window evidence, exclusive staging and pending-to-final publication.
//!
//! Evidence is written once with `create_new` under an exclusive staging
//! directory. A failing window leaves `evidence.pending.json`; a passing
//! window renames it to `evidence.final.json` only after cleanup succeeded,
//! so a pass artifact can never exist without a completed cleanup.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hash::FileHasher;
#[cfg(windows)]
use crate::spec::{check_use_path, revalidate_use_path};
use crate::spec::{
    validate_probe_args, COMMIT_HEX_LEN, HASH_HEX_LEN, MAX_FILTER_ID_BYTES, MAX_WINDOW_ID_BYTES,
};
use crate::state::{
    RestoreAction, RestoreOutcome, ServiceObservation, ServiceStartType, WindivertState,
    WINDIVERT_SERVICE_NAME,
};
use crate::status::{StatusSnapshot, STATUS_SERVICE_NAME, STATUS_STATE_RUNNING};
use crate::text::{display_path, is_ascii_text, parse_hex_exact, sanitize};

/// Evidence schema version understood by this binary.
///
/// Version 2 adds the journaled service name in every transition, the
/// observed-configuration binding and the restore record. Version 1 never
/// carried live evidence (the binary rejected live at parse time).
/// Version 3 adds the window mode: a dry-run rehearsal publishes a distinct
/// dry-run artifact and can never validate as a live pass.
/// Version 4 adds the post-cleanup residue observation (`cleanup`): a pass
/// must prove the install record and both product roots are absent unless
/// the uninstall report lists preserved files.
/// Version 5 adds the post-cleanup AdaptiveDPI service observation and ties
/// each preserved entry to the observed residue, so a preserved name can no
/// longer excuse unexplained leftovers.
/// Version 6 adds the observed residual entry lists (`install_entries` and
/// `data_entries`): a pass requires the observed install set to equal the
/// preserved set and the observed data set to be a subset of the known
/// data-root artifacts, with every preserved entry observed on disk.
/// Version 7 makes `config_version` optional until a status sample is
/// accepted, rejects product-owned names in preserved residue and lets a
/// preserved directory explain its whole observed subtree.
pub const EVIDENCE_SCHEMA_VERSION: u32 = 7;

/// Pending evidence file name.
pub const EVIDENCE_PENDING_FILE: &str = "evidence.pending.json";

/// Final evidence file name.
pub const EVIDENCE_FINAL_FILE: &str = "evidence.final.json";

/// SHA-256 sidecar written only after the final rename succeeds.
pub const EVIDENCE_FINAL_DIGEST_FILE: &str = "evidence.final.json.sha256";

/// Dry-run evidence file name: a rehearsal publishes here, never as final.
pub const EVIDENCE_DRYRUN_FILE: &str = "evidence.dryrun.json";

/// SHA-256 sidecar written only after the dry-run rename succeeds.
pub const EVIDENCE_DRYRUN_DIGEST_FILE: &str = "evidence.dryrun.json.sha256";

/// The only lifecycle CLI command steps, in the order a window may invoke them.
pub const CLI_COMMAND_SEQUENCE: [&str; 4] = ["install", "start", "stop", "uninstall"];

/// Repeatable journal step for one `adpi-cli status --json` invocation.
///
/// Status polling runs a bounded series of read-only invocations; every
/// attempt is recorded under this step so polling is visible in evidence.
pub const STATUS_COMMAND_STEP: &str = "status";

/// Maximum length of a captured CLI stream carried in evidence.
pub const MAX_EVIDENCE_TEXT_BYTES: usize = 1024 * 1024;

/// One transition-journal step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStep {
    /// State observed before the window changed anything.
    PreWindow,
    /// State observed after the CLI installed the service.
    AfterInstall,
    /// State observed after the CLI started the service.
    AfterStart,
    /// State observed after the CLI stopped the service.
    AfterStop,
    /// State observed after uninstall, compared with [Self::PreWindow].
    Restore,
}

impl JournalStep {
    /// Stable text used in evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreWindow => "pre_window",
            Self::AfterInstall => "after_install",
            Self::AfterStart => "after_start",
            Self::AfterStop => "after_stop",
            Self::Restore => "restore",
        }
    }

    /// The five steps a passing window must record, in order.
    #[must_use]
    pub const fn required_sequence() -> [Self; 5] {
        [
            Self::PreWindow,
            Self::AfterInstall,
            Self::AfterStart,
            Self::AfterStop,
            Self::Restore,
        ]
    }
}

/// One journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Journal step.
    pub step: JournalStep,
    /// Service name this entry describes. Always the journaled WinDivert
    /// service, recorded so a later reader never has to infer it from the
    /// reader implementation.
    pub service: String,
    /// WinDivert state observed at that step.
    pub windivert: WindivertState,
    /// Observation time, Unix milliseconds.
    pub unix_ms: u64,
    /// SCM start type observed with `QueryServiceConfigW`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<ServiceStartType>,
    /// Raw `dwStartType` observed with `QueryServiceConfigW`, when available.
    /// Unknown start types stay distinguishable across journal round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_start_type: Option<u32>,
    /// SCM image path observed with `QueryServiceConfigW`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
}

impl Transition {
    /// Creates an entry.
    #[must_use]
    pub fn new(step: JournalStep, windivert: WindivertState, unix_ms: u64) -> Self {
        Self {
            step,
            service: WINDIVERT_SERVICE_NAME.to_owned(),
            windivert,
            unix_ms,
            start_type: None,
            raw_start_type: None,
            image_path: None,
        }
    }

    /// Creates an entry carrying the full read-only service observation.
    #[must_use]
    pub fn from_observation(
        step: JournalStep,
        observed: &ServiceObservation,
        unix_ms: u64,
    ) -> Self {
        Self {
            step,
            service: WINDIVERT_SERVICE_NAME.to_owned(),
            windivert: observed.state,
            unix_ms,
            start_type: Some(observed.start_type),
            raw_start_type: observed.raw_start_type,
            image_path: observed.image_path.clone(),
        }
    }

    /// Reconstructs the read-only observation this entry journaled.
    ///
    /// The journal keeps the start type optional for entries written from an
    /// absent service; an absent baseline compares as `Unknown`, matching the
    /// production SCM reader. The raw start-type value round-trips so the
    /// restore comparison never collapses two unknown values together.
    #[must_use]
    pub fn observation(&self) -> ServiceObservation {
        ServiceObservation {
            state: self.windivert,
            start_type: self.start_type.unwrap_or(ServiceStartType::Unknown),
            image_path: self.image_path.clone(),
            raw_start_type: self.raw_start_type,
        }
    }
}

/// Final window outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Every step succeeded and cleanup restored the baseline.
    Pass,
    /// At least one step failed; the final artifact is not published.
    Fail,
}

impl Outcome {
    /// Stable text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// Window mode the evidence was produced in.
///
/// A dry-run rehearsal drives the same sequence against in-process fakes but
/// never touches elevation, SCM, driver or network; its artifact must never
/// be presentable as a live pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunMode {
    /// Owner-present live window.
    Live,
    /// Test-only rehearsal against fakes.
    DryRun,
}

impl RunMode {
    /// Stable text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::DryRun => "dry-run",
        }
    }
}

/// Real counters observed during the window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    /// CLI invocations attempted.
    pub cli_commands: u32,
    /// CLI invocations that exited non-zero or could not start.
    ///
    /// Only lifecycle commands and the accepted sample of a successful
    /// status batch count here: a superseded non-zero retry inside a batch
    /// that later attached is journaled history, not a failure, and a failed
    /// batch never counts because its window failure already blocks a pass on
    /// its own. A passing window therefore always records zero.
    pub cli_failures: u32,
    /// Probe exit code, when one was produced.
    pub probe_exit_code: Option<i32>,
    /// The bounded probe wait expired.
    pub probe_timed_out: bool,
    /// The job was terminated by the runner.
    pub probe_killed: bool,
    /// Processes still active after the direct probe child exited and were
    /// terminated by the runner.
    pub leftover_processes_terminated: u32,
    /// Job accounting active-process count immediately before close.
    pub active_processes_at_close: u32,
    /// Job accounting total-process count observed at close.
    pub total_processes: u32,
    /// Probe wall time in milliseconds.
    pub probe_wall_ms: u64,
}

/// One CLI invocation recorded in evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliCommandRecord {
    /// Subcommand name.
    pub step: String,
    /// Process exit code, when one was produced.
    pub exit_code: Option<i32>,
    /// Bounded wait wall time in milliseconds.
    pub wall_ms: u64,
    /// Capped, sanitized stdout.
    pub stdout: String,
    /// Capped, sanitized stderr.
    pub stderr: String,
}

/// Install command report captured from the CLI `--json` stdout.
///
/// The orchestrator parses the install command's stdout; a missing or
/// unparsable report fails the window so evidence never claims an install it
/// cannot describe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallReportSummary {
    /// Install root reported by the CLI.
    pub install_root: String,
    /// Data root reported by the CLI.
    pub data_root: String,
    /// Service state reported by the CLI.
    ///
    /// Only [`INSTALL_REPORT_ALLOWED_STATES`] can pass; the install command
    /// registers a demand-start service and must not start it.
    pub state: String,
}

/// Service states an install report may name.
///
/// `adpi-cli install` registers a demand-start service and does not start it,
/// so the contract pins `stopped`; `installed` is accepted as a compatibility
/// spelling of the same post-install state. A report that says `running` (or
/// anything else) means the command did more than install or speaks a
/// different contract, so the parser and the pass gate both refuse it.
pub const INSTALL_REPORT_ALLOWED_STATES: [&str; 2] = ["stopped", "installed"];

/// True when `state` is an allowlisted post-install service state.
#[must_use]
pub fn install_report_state_allowed(state: &str) -> bool {
    INSTALL_REPORT_ALLOWED_STATES
        .iter()
        .any(|allowed| state.eq_ignore_ascii_case(allowed))
}

/// Post-cleanup residue observation.
///
/// Read read-only after uninstall/restore: the AdaptiveDPI service state, the
/// install record (`%ProgramData%\\AdaptiveDPI\\install.json`) and both product
/// roots (`%ProgramFiles%\\AdaptiveDPI`, `%ProgramData%\\AdaptiveDPI`).
/// A pass requires the service to be absent and every piece of residue to be
/// explained by the preserved files the uninstall report named; anything else
/// fails closed (see [CleanupObservation::check]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupObservation {
    /// True when the install record is still present after cleanup.
    pub record_present: bool,
    /// True when `%ProgramFiles%\\AdaptiveDPI` still exists after cleanup.
    pub install_root_exists: bool,
    /// True when `%ProgramData%\\AdaptiveDPI` still exists after cleanup.
    pub data_root_exists: bool,
    /// AdaptiveDPI service state observed after cleanup.
    ///
    /// A pass requires [WindivertState::Absent]: `uninstall` removes the
    /// service registration, so a `STOPPED` or `RUNNING` service means the
    /// cleanup did not complete.
    pub adpi_state: WindivertState,
    /// Foreign or modified files the uninstall report preserved, relative to
    /// the install root. Empty when the uninstall removed everything it owned.
    #[serde(default)]
    pub preserved_files: Vec<String>,
    /// Residual entries observed under the install root after cleanup,
    /// relative to that root. Must equal `preserved_files` as a set when
    /// residue remains; empty when the install root is gone.
    #[serde(default)]
    pub install_entries: Vec<String>,
    /// Residual entries observed under the data root after cleanup, relative
    /// to that root. Must be a subset of the known data-root artifacts and
    /// must contain the install record when residue remains; empty when the
    /// data root is gone.
    #[serde(default)]
    pub data_entries: Vec<String>,
}

/// Maximum number of preserved entries a cleanup observation accepts.
pub const MAX_CLEANUP_PRESERVED_FILES: usize = 64;

/// Maximum length of one preserved path, in bytes.
pub const MAX_CLEANUP_PRESERVED_PATH_BYTES: usize = 260;

/// Known data-root artifacts that may remain alongside the install record
/// when foreign files are preserved: the CLI keeps `install.json` as the
/// ownership evidence a later retry needs, and the WinDivert payload keeps
/// `windivert.json` for the same reason. Any other data-root entry fails.
/// Both names come from the installer constants, so a rename there cannot
/// silently diverge from this gate.
pub const KNOWN_DATA_ROOT_RESIDUE: [&str; 2] = [
    adpi_win::installer::INSTALL_RECORD_FILE,
    adpi_win::installer::WINDIVERT_RECORD_FILE,
];

/// Maximum number of observed residual entries accepted under one root.
pub const MAX_CLEANUP_RESIDUE_ENTRIES: usize = 1024;

impl Default for CleanupObservation {
    fn default() -> Self {
        Self {
            record_present: false,
            install_root_exists: false,
            data_root_exists: false,
            adpi_state: WindivertState::Absent,
            preserved_files: Vec::new(),
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        }
    }
}

impl CleanupObservation {
    /// Validates the observation as a consistent post-cleanup picture.
    ///
    /// A clean uninstall removes the service, the install record and both
    /// product roots and preserves nothing. The CLI keeps the record, the
    /// install root and the data root only when it preserved foreign or
    /// modified payload files, so a non-empty list must explain **every**
    /// observed piece of residue: each entry is a bounded path relative to the
    /// install root, and the install root, the install record and the data
    /// root must all be present. Anything else fails closed instead of letting
    /// an unrelated preserved name excuse leftover residue.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message naming the rule that did not hold.
    pub fn check(&self) -> Result<(), String> {
        if self.adpi_state != WindivertState::Absent {
            return Err(format!(
                "the AdaptiveDPI service is '{}' after cleanup; expected absent",
                self.adpi_state
            ));
        }
        if self.preserved_files.len() > MAX_CLEANUP_PRESERVED_FILES {
            return Err(format!(
                "cleanup preserved_files lists {} entries; at most {MAX_CLEANUP_PRESERVED_FILES} are accepted",
                self.preserved_files.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for name in &self.preserved_files {
            check_preserved_entry(name)?;
            if is_product_owned_install_name(name) {
                return Err(format!(
                    "cleanup preserved file '{name}' is a product-owned install-root name"
                ));
            }
            if !seen.insert(normalize_residue(name)) {
                return Err(format!("cleanup preserved_files repeats '{name}'"));
            }
        }
        if self.install_entries.len() > MAX_CLEANUP_RESIDUE_ENTRIES
            || self.data_entries.len() > MAX_CLEANUP_RESIDUE_ENTRIES
        {
            return Err(format!(
                "cleanup residue lists too many entries; at most {MAX_CLEANUP_RESIDUE_ENTRIES} per root are accepted"
            ));
        }
        let mut seen_install = BTreeSet::new();
        for name in &self.install_entries {
            check_residue_entry("cleanup install_entries", name)?;
            if is_product_owned_install_name(name) {
                return Err(format!(
                    "cleanup install residue '{name}' is a product-owned install-root name"
                ));
            }
            if !seen_install.insert(normalize_residue(name)) {
                return Err(format!("cleanup install_entries repeats '{name}'"));
            }
        }
        let mut seen_data = BTreeSet::new();
        for name in &self.data_entries {
            check_residue_entry("cleanup data_entries", name)?;
            if !seen_data.insert(normalize_residue(name)) {
                return Err(format!("cleanup data_entries repeats '{name}'"));
            }
        }
        if self.preserved_files.is_empty() {
            if self.record_present || self.install_root_exists || self.data_root_exists {
                return Err(
                    "post-cleanup residue remains: the install record or a product root exists with no preserved files"
                        .to_owned(),
                );
            }
            if !self.install_entries.is_empty() || !self.data_entries.is_empty() {
                return Err(
                    "post-cleanup residue remains: residual entries observed with no preserved files"
                        .to_owned(),
                );
            }
            return Ok(());
        }
        if !self.install_root_exists {
            return Err(
                "cleanup preserved_files are relative to the install root, but '%ProgramFiles%\\AdaptiveDPI' is absent"
                    .to_owned(),
            );
        }
        if !self.record_present {
            return Err(
                "cleanup preserved_files keep the install record, but no install record was observed"
                    .to_owned(),
            );
        }
        if !self.data_root_exists {
            return Err(
                "cleanup preserved_files keep the install record, but '%ProgramData%\\AdaptiveDPI' is absent"
                    .to_owned(),
            );
        }
        let preserved: BTreeSet<String> = self
            .preserved_files
            .iter()
            .map(|name| normalize_residue(name))
            .collect();
        let install: BTreeSet<String> = self
            .install_entries
            .iter()
            .map(|name| normalize_residue(name))
            .collect();
        let data: BTreeSet<String> = self
            .data_entries
            .iter()
            .map(|name| normalize_residue(name))
            .collect();
        let known: BTreeSet<String> = KNOWN_DATA_ROOT_RESIDUE
            .iter()
            .map(|name| normalize_residue(name))
            .collect();
        for observed in &install {
            if !preserved.iter().any(|name| residue_covers(name, observed)) {
                return Err(format!(
                    "post-cleanup install residue '{observed}' is not in preserved_files"
                ));
            }
        }
        for name in &preserved {
            if !install.iter().any(|entry| residue_covers(name, entry)) {
                return Err(format!(
                    "cleanup preserved file '{name}' was not observed under the install root"
                ));
            }
        }
        for observed in &data {
            if known.contains(observed) {
                continue;
            }
            let is_parent = known
                .iter()
                .any(|name| name.starts_with(&format!("{observed}/")));
            if !is_parent {
                return Err(format!(
                    "post-cleanup data residue '{observed}' is not a known data-root artifact"
                ));
            }
        }
        if !data.contains(&normalize_residue(adpi_win::installer::INSTALL_RECORD_FILE)) {
            return Err(
                "cleanup preserved_files keep the install record, but 'install.json' was not observed under the data root"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// Normalizes a residue path for case-insensitive comparison: backslashes
/// become slashes and ASCII letters become lowercase. Validation already
/// rejects empty components, so no collapsing is done here.
fn normalize_residue(name: &str) -> String {
    name.replace('\\', "/").to_ascii_lowercase()
}

/// True when any path component of `name` is a product-owned install-root
/// name.
///
/// The installer writes a flat install root, but residue is a path, not a
/// single file name: checking only the top level would let
/// `subdir\adpi-service.exe` (or a preserved directory holding the product's
/// own payload) excuse a product file as "foreign" residue and hide an
/// incomplete uninstall. Every component is therefore compared
/// case-insensitively against the installer's owned set, which is built from
/// the same constants the installer and the WinDivert copy use.
fn is_product_owned_install_name(name: &str) -> bool {
    name.split(['\\', '/']).any(is_product_owned_component)
}

/// True when one path component names a file the installer owns.
fn is_product_owned_component(component: &str) -> bool {
    let matches = |owned: &str| component.eq_ignore_ascii_case(owned);
    matches(adpi_win::installer::SERVICE_BINARY_FILE)
        || matches(adpi_win::installer::OWNER_SID_FILE)
        || matches(adpi_win::installer::INSTALL_RECORD_FILE)
        || matches(adpi_win::installer::WINDIVERT_RECORD_FILE)
        || adpi_win::installer::CONFIG_FILES
            .iter()
            .any(|file| matches(file))
        || adpi_win::installer::WINDIVERT_INSTALL_ROOT_FILE_NAMES
            .iter()
            .any(|file| matches(file))
}

/// True when `a` is a directory entry explaining `b` (or vice versa): a
/// preserved directory accounts for every observed entry below it, and a
/// preserved file inside a directory accounts for the observed directory.
fn residue_covers(a: &str, b: &str) -> bool {
    a == b || b.starts_with(&format!("{a}/")) || a.starts_with(&format!("{b}/"))
}

/// Validates one preserved entry as a bounded, relative payload path.
fn check_preserved_entry(name: &str) -> Result<(), String> {
    check_residue_entry("cleanup preserved_files", name)
        .map(|_| ())
        .map_err(|message| {
            message.replace("cleanup preserved_files entry", "cleanup preserved file")
        })
}

/// Validates one observed residual entry with the same shape rules as a
/// preserved entry, naming the field that did not hold.
fn check_residue_entry(field: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || !is_ascii_text(name) {
        return Err(format!("{field} must be non-empty ASCII text"));
    }
    if name.len() > MAX_CLEANUP_PRESERVED_PATH_BYTES {
        return Err(format!(
            "{field} entry '{name}' is longer than {MAX_CLEANUP_PRESERVED_PATH_BYTES} bytes"
        ));
    }
    if name.contains(':') || name.starts_with('\\') || name.starts_with('/') {
        return Err(format!("{field} entry '{name}' is not a relative path"));
    }
    for component in name.split(['\\', '/']) {
        check_residue_component(field, name, component)?;
    }
    Ok(())
}

/// Validates one path component of an observed or preserved entry.
fn check_residue_component(field: &str, name: &str, component: &str) -> Result<(), String> {
    if component.is_empty() {
        return Err(format!(
            "{field} entry '{name}' has an empty path component"
        ));
    }
    if component == "." || component == ".." {
        return Err(format!("{field} entry '{name}' has a traversal component"));
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(format!(
            "{field} entry '{name}' ends a component in dot or space"
        ));
    }
    let base = component.split('.').next().unwrap_or(component);
    if is_reserved_device_name(base) {
        return Err(format!(
            "{field} entry '{name}' uses a reserved device name"
        ));
    }
    Ok(())
}

/// Windows reserved device names, compared case-insensitively without the
/// extension: CON, PRN, AUX, NUL, COM1-9 and LPT1-9.
fn is_reserved_device_name(base: &str) -> bool {
    let upper = base.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if upper.len() == 4 {
        let (head, tail) = upper.split_at(3);
        if (head == "COM" || head == "LPT")
            && tail.len() == 1
            && matches!(tail.as_bytes()[0], b'1'..=b'9')
        {
            return true;
        }
    }
    false
}

/// Window-scoped evidence document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Schema version.
    pub schema_version: u32,
    /// Window mode: only live evidence can validate as a pass, and only
    /// live evidence is ever published as final.
    pub mode: RunMode,
    /// Operator-supplied window id.
    pub window_id: String,
    /// Per-run nonce.
    pub nonce: String,
    /// Candidate commit.
    pub commit: String,
    /// SHA-256 of the candidate binary.
    pub binary_sha256: String,
    /// SHA-256 of the CLI binary.
    pub cli_sha256: String,
    /// SHA-256 of the probe binary.
    pub probe_sha256: String,
    /// SHA-256 of the WinDivert ZIP.
    pub windivert_zip_sha256: String,
    /// Absolute path of the controller executable that ran the window.
    ///
    /// Resolved from the running executable before any side effect; the
    /// manifest commit below must equal [`Evidence::commit`].
    pub controller_path: String,
    /// SHA-256 of the controller executable, verified against the manifest.
    pub controller_sha256: String,
    /// SHA-256 of the staged `hashes.json` manifest bytes.
    pub controller_manifest_sha256: String,
    /// Commit recorded in the staging manifest; must equal the run commit
    /// (the attested, reviewed commit).
    pub controller_manifest_commit: String,
    /// Configuration version **observed** in `adpi-cli status --json`.
    /// Absent until a status sample is accepted: an operator
    /// `--config-version` is only an expectation and is never recorded as an
    /// observation. A pass must bind the observed value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<u64>,
    /// Filter id **observed** in the status document, when the service
    /// reports one. The shipped document carries none (the live status shape
    /// has no filter id), so this is absent rather than an operator-supplied
    /// claim; an operator `--filter-id` is an optional expectation only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_id: Option<String>,
    /// Arguments handed to the probe; a bare probe binary cannot run.
    pub probe_args: Vec<String>,
    /// Final outcome.
    pub outcome: Outcome,
    /// Failure explanation; present exactly for a failed outcome.
    pub failure: Option<String>,
    /// Window start, Unix milliseconds.
    pub started_unix_ms: u64,
    /// Window finish, Unix milliseconds.
    pub finished_unix_ms: u64,
    /// Observed counters.
    pub counters: Counters,
    /// Install command report parsed from the CLI stdout.
    pub install: Option<InstallReportSummary>,
    /// Status sample taken after start, before the probe; it proves the
    /// attached pipeline the probe ran against.
    pub status_before: Option<StatusSnapshot>,
    /// Status sample taken after the probe; it captures the real counters.
    pub status_after: Option<StatusSnapshot>,
    /// Per-command step, exit code, wall time and captured streams.
    pub commands: Vec<CliCommandRecord>,
    /// Transition journal.
    pub transitions: Vec<Transition>,
    /// Foreign WinDivert restore record: what the window observed after
    /// cleanup, what it did, and the final observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<RestoreOutcome>,
    /// Post-cleanup residue observation: install record plus both product
    /// roots, with the preserved files the uninstall report named.
    /// Required for a pass; a fail before cleanup may omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<CleanupObservation>,
}

/// Run inputs evidence must be bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunBinding<'a> {
    /// Window mode the run executed in.
    pub mode: RunMode,
    /// Operator-supplied window identifier.
    pub window_id: &'a str,
    /// Per-run nonce.
    pub nonce: &'a str,
    /// Configuration version observed in the accepted status document,
    /// absent when no sample was accepted.
    pub config_version: Option<u64>,
    /// Filter id observed in the accepted status document, when reported.
    pub filter_id: Option<&'a str>,
    /// Arguments handed to the probe.
    pub probe_args: &'a [String],
    /// Candidate Git commit the window attested.
    pub commit: &'a str,
    /// Pinned SHA-256 of the candidate binary.
    pub binary_sha256: &'a str,
    /// Pinned SHA-256 of the CLI binary.
    pub cli_sha256: &'a str,
    /// Pinned SHA-256 of the probe binary.
    pub probe_sha256: &'a str,
    /// Pinned SHA-256 of the WinDivert ZIP.
    pub windivert_zip_sha256: &'a str,
    /// Absolute path of the controller executable that ran the window.
    pub controller_path: &'a str,
    /// SHA-256 of the controller executable.
    pub controller_sha256: &'a str,
    /// SHA-256 of the staged `hashes.json` manifest bytes.
    pub controller_manifest_sha256: &'a str,
    /// Commit recorded in the staging manifest.
    pub controller_manifest_commit: &'a str,
}

impl Evidence {
    /// Checks schema, invariants and pass/fail rules.
    ///
    /// The pass shape holds for both modes: a rehearsal must satisfy every
    /// structural pass rule to be publishable as a dry-run artifact.
    /// Liveness is not decided here: `validate_bound` refuses a mode
    /// mismatch with the run, `publish_pass` accepts only live evidence and
    /// `publish_dryrun` accepts only rehearsals.
    ///
    /// # Errors
    ///
    /// Returns a precise ASCII message for every violation.
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.schema_version != EVIDENCE_SCHEMA_VERSION {
            return Err(invalid(format!(
                "schema version {} is not {EVIDENCE_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        for (label, value) in [
            ("window_id", self.window_id.as_str()),
            ("nonce", self.nonce.as_str()),
            ("commit", self.commit.as_str()),
            ("binary_sha256", self.binary_sha256.as_str()),
            ("cli_sha256", self.cli_sha256.as_str()),
            ("probe_sha256", self.probe_sha256.as_str()),
            ("windivert_zip_sha256", self.windivert_zip_sha256.as_str()),
            ("controller_path", self.controller_path.as_str()),
            ("controller_sha256", self.controller_sha256.as_str()),
            (
                "controller_manifest_sha256",
                self.controller_manifest_sha256.as_str(),
            ),
            (
                "controller_manifest_commit",
                self.controller_manifest_commit.as_str(),
            ),
        ] {
            if !is_ascii_text(value) {
                return Err(invalid(format!("{label} must be ASCII text")));
            }
        }
        if self.controller_path.is_empty() {
            return Err(invalid("controller_path must not be empty"));
        }
        if !valid_token(&self.window_id, MAX_WINDOW_ID_BYTES, b"-_") {
            return Err(invalid("window_id is not a valid token"));
        }
        if let Some(filter_id) = self.filter_id.as_deref() {
            if !valid_token(filter_id, MAX_FILTER_ID_BYTES, b".:-") {
                return Err(invalid("filter_id is not a valid token"));
            }
        }
        parse_hex_exact(&self.nonce, 16, "nonce").map_err(invalid)?;
        parse_hex_exact(&self.commit, COMMIT_HEX_LEN / 2, "commit").map_err(invalid)?;
        parse_hex_exact(
            &self.controller_manifest_commit,
            COMMIT_HEX_LEN / 2,
            "controller_manifest_commit",
        )
        .map_err(invalid)?;
        if self.controller_manifest_commit != self.commit {
            return Err(invalid(
                "controller manifest commit does not match the run commit",
            ));
        }
        for (label, value) in [
            ("binary_sha256", self.binary_sha256.as_str()),
            ("cli_sha256", self.cli_sha256.as_str()),
            ("probe_sha256", self.probe_sha256.as_str()),
            ("windivert_zip_sha256", self.windivert_zip_sha256.as_str()),
            ("controller_sha256", self.controller_sha256.as_str()),
            (
                "controller_manifest_sha256",
                self.controller_manifest_sha256.as_str(),
            ),
        ] {
            parse_hex_exact(value, HASH_HEX_LEN / 2, label).map_err(invalid)?;
        }
        for (label, sample) in [
            ("status_before", &self.status_before),
            ("status_after", &self.status_after),
        ] {
            if let Some(sample) = sample {
                validate_snapshot(label, sample)?;
            }
        }
        if self.finished_unix_ms < self.started_unix_ms {
            return Err(invalid("finished_unix_ms precedes started_unix_ms"));
        }
        let mut previous: Option<u64> = None;
        for transition in &self.transitions {
            if transition.service != WINDIVERT_SERVICE_NAME {
                return Err(invalid(format!(
                    "journal step '{}' names service '{}'; expected '{WINDIVERT_SERVICE_NAME}'",
                    transition.step.as_str(),
                    sanitize(&transition.service)
                )));
            }
            if let Some(previous) = previous {
                if transition.unix_ms < previous {
                    return Err(invalid(
                        "transition journal times must be monotonically non-decreasing",
                    ));
                }
            }
            previous = Some(transition.unix_ms);
        }
        if let Some(last) = previous {
            if self.finished_unix_ms < last {
                return Err(invalid("finished_unix_ms precedes the last journal entry"));
            }
        }
        if self.counters.cli_failures > self.counters.cli_commands {
            return Err(invalid("cli_failures exceeds cli_commands"));
        }
        validate_probe_args(&self.probe_args)
            .map_err(|message| invalid(format!("probe_args: {message}")))?;
        self.validate_commands()?;
        if self.transitions.is_empty() {
            return Err(invalid("transition journal is empty"));
        }
        match self.outcome {
            Outcome::Pass => self.validate_pass_shape(),
            Outcome::Fail => self.validate_fail(),
        }
    }

    /// Checks this evidence against the inputs of the run that produced it.
    ///
    /// Schema and invariant checks run first; the binding then proves the
    /// document describes this window, nonce, config version, filter id and
    /// controller identity instead of another run.
    ///
    /// # Errors
    ///
    /// Returns a precise ASCII message for any schema, invariant or binding
    /// violation.
    pub fn validate_bound(&self, binding: &RunBinding<'_>) -> Result<(), EvidenceError> {
        self.validate()?;
        if self.mode != binding.mode {
            return Err(invalid("evidence mode does not match the run"));
        }
        if self.window_id != binding.window_id {
            return Err(invalid("evidence window_id does not match the run"));
        }
        if self.nonce != binding.nonce {
            return Err(invalid("evidence nonce does not match the run"));
        }
        if self.config_version != binding.config_version {
            return Err(invalid("evidence config_version does not match the run"));
        }
        if self.filter_id.as_deref() != binding.filter_id {
            return Err(invalid("evidence filter_id does not match the run"));
        }
        if self.probe_args != binding.probe_args {
            return Err(invalid("evidence probe_args do not match the run"));
        }
        if self.commit != binding.commit {
            return Err(invalid("evidence commit does not match the run"));
        }
        if self.controller_path != binding.controller_path {
            return Err(invalid("evidence controller_path does not match the run"));
        }
        if self.controller_manifest_commit != binding.controller_manifest_commit {
            return Err(invalid(
                "evidence controller_manifest_commit does not match the run",
            ));
        }
        for (label, value, bound) in [
            (
                "binary_sha256",
                self.binary_sha256.as_str(),
                binding.binary_sha256,
            ),
            ("cli_sha256", self.cli_sha256.as_str(), binding.cli_sha256),
            (
                "probe_sha256",
                self.probe_sha256.as_str(),
                binding.probe_sha256,
            ),
            (
                "windivert_zip_sha256",
                self.windivert_zip_sha256.as_str(),
                binding.windivert_zip_sha256,
            ),
            (
                "controller_sha256",
                self.controller_sha256.as_str(),
                binding.controller_sha256,
            ),
            (
                "controller_manifest_sha256",
                self.controller_manifest_sha256.as_str(),
                binding.controller_manifest_sha256,
            ),
        ] {
            if value != bound {
                return Err(invalid(format!("evidence {label} does not match the run")));
            }
        }
        for (label, sample) in [
            ("status_before", &self.status_before),
            ("status_after", &self.status_after),
        ] {
            if let Some(sample) = sample {
                if sample.service != STATUS_SERVICE_NAME {
                    return Err(invalid(format!(
                        "{label} service '{}' is not {STATUS_SERVICE_NAME}",
                        sanitize(&sample.service)
                    )));
                }
            }
        }
        Ok(())
    }

    /// Checks that the recorded commands are a lifecycle-ordered subsequence
    /// with repeatable status records, bounded ASCII streams and a count that
    /// matches the counters. Lifecycle steps appear at most once and in
    /// order; status attempts may repeat anywhere. A failed window may skip
    /// steps; it may never reorder or duplicate lifecycle steps.
    fn validate_commands(&self) -> Result<(), EvidenceError> {
        if self.commands.len() != usize::try_from(self.counters.cli_commands).unwrap_or(usize::MAX)
        {
            return Err(invalid("the CLI command records do not match cli_commands"));
        }
        let mut previous_position: Option<usize> = None;
        for command in &self.commands {
            if command.step == STATUS_COMMAND_STEP {
                Self::validate_streams(command)?;
                continue;
            }
            let Some(position) = CLI_COMMAND_SEQUENCE
                .iter()
                .position(|step| *step == command.step)
            else {
                return Err(invalid(format!(
                    "unknown CLI command step '{}'",
                    sanitize(&command.step)
                )));
            };
            if self
                .commands
                .iter()
                .filter(|earlier| earlier.step == command.step)
                .count()
                > 1
            {
                return Err(invalid(format!(
                    "duplicate CLI command step '{}'",
                    command.step
                )));
            }
            if previous_position.is_some_and(|previous| previous >= position) {
                return Err(invalid(format!(
                    "CLI command order requires '{}' after '{}', got '{}'",
                    CLI_COMMAND_SEQUENCE
                        .get(position.saturating_add(1))
                        .copied()
                        .unwrap_or("no further command"),
                    previous_position
                        .and_then(|earlier| CLI_COMMAND_SEQUENCE.get(earlier))
                        .copied()
                        .unwrap_or("none"),
                    sanitize(&command.step)
                )));
            }
            previous_position = Some(position);
            Self::validate_streams(command)?;
        }
        Ok(())
    }

    fn validate_streams(command: &CliCommandRecord) -> Result<(), EvidenceError> {
        for (label, value) in [
            ("stdout", command.stdout.as_str()),
            ("stderr", command.stderr.as_str()),
        ] {
            if !is_ascii_text(value) || value.len() > MAX_EVIDENCE_TEXT_BYTES {
                return Err(invalid(format!(
                    "CLI command {label} must be capped ASCII text"
                )));
            }
        }
        Ok(())
    }

    /// Structural pass rules shared by live windows and rehearsals.
    ///
    /// A dry-run document satisfies this exactly like a live one; only the
    /// publish gates and the run binding decide which artifact it may become.
    fn validate_pass_shape(&self) -> Result<(), EvidenceError> {
        if self.failure.is_some() {
            return Err(invalid("a passing window must not carry a failure"));
        }
        let lifecycle = self
            .commands
            .iter()
            .filter(|command| command.step != STATUS_COMMAND_STEP)
            .count();
        if lifecycle != CLI_COMMAND_SEQUENCE.len() {
            return Err(invalid(format!(
                "a passing window must record install/start/stop/uninstall exactly once, got {lifecycle} lifecycle commands"
            )));
        }
        let status_records = self
            .commands
            .iter()
            .filter(|command| command.step == STATUS_COMMAND_STEP)
            .count();
        if status_records < 2 {
            return Err(invalid(format!(
                "a passing window must journal at least two status samples in the command journal, got {status_records}"
            )));
        }
        if self.counters.cli_failures != 0 {
            return Err(invalid("a passing window must not record CLI failures"));
        }
        // Lifecycle steps never retry, so each must be exit 0. Status
        // sampling retries read-only reads: every attempt is journaled, but
        // only the accepted sample of each sampling operation (the last
        // record of each contiguous `status` run) gates a pass. A superseded
        // non-zero retry is journaled history, not a failure.
        let mut pending_status: Option<&CliCommandRecord> = None;
        for command in &self.commands {
            if command.step == STATUS_COMMAND_STEP {
                pending_status = Some(command);
                continue;
            }
            if let Some(accepted) = pending_status.take() {
                if accepted.exit_code != Some(0) {
                    return Err(invalid(
                        "a passing window requires exit code 0 for the accepted status sample",
                    ));
                }
            }
            if command.exit_code != Some(0) {
                return Err(invalid(format!(
                    "a passing window requires exit code 0 for lifecycle command '{}'",
                    sanitize(&command.step)
                )));
            }
        }
        if let Some(accepted) = pending_status {
            if accepted.exit_code != Some(0) {
                return Err(invalid(
                    "a passing window requires exit code 0 for the accepted status sample",
                ));
            }
        }
        if self.counters.total_processes < 1 {
            return Err(invalid(
                "a passing window must observe at least one probe process",
            ));
        }
        if self.counters.probe_exit_code != Some(0) {
            return Err(invalid("a passing window requires probe exit code 0"));
        }
        if self.counters.probe_timed_out || self.counters.probe_killed {
            return Err(invalid(
                "a passing window must not time out or kill the probe",
            ));
        }
        if self.counters.leftover_processes_terminated != 0
            || self.counters.active_processes_at_close != 0
        {
            return Err(invalid("a passing window must leave no probe process"));
        }
        let Some(install) = &self.install else {
            return Err(invalid("a passing window must carry the install report"));
        };
        for (label, value) in [
            ("install_root", install.install_root.as_str()),
            ("data_root", install.data_root.as_str()),
            ("state", install.state.as_str()),
        ] {
            if !is_ascii_text(value) || value.is_empty() {
                return Err(invalid(format!(
                    "a passing window needs a non-empty ASCII install {label}"
                )));
            }
        }
        // Install registers the service without starting it: any other state
        // (in particular `running`) means the install did more than the
        // contract, so the pass is refused instead of being explained away.
        if !install_report_state_allowed(&install.state) {
            return Err(invalid(format!(
                "install state '{}' is not an allowlisted post-install state ({})",
                sanitize(&install.state),
                INSTALL_REPORT_ALLOWED_STATES.join(", ")
            )));
        }
        // One rule for every baseline: install never creates the driver
        // service (the orchestrator fails the window when after_install
        // differs from the baseline), so install cannot produce Running on
        // a clean machine. Service start is what loads the driver, so
        // after_start must observe SCM Running whether the baseline was a
        // foreign driver (which must be preserved) or Absent (where the
        // transition is the driver-load evidence). The attached status pair
        // with advancing counters below proves the pipeline, not the load.
        for entry in &self.transitions {
            if entry.step == JournalStep::AfterStart && entry.windivert != WindivertState::Running {
                return Err(invalid(format!(
                    "WinDivert must be running at {}, got '{}'",
                    entry.step.as_str(),
                    entry.windivert
                )));
            }
            // A foreign driver's identity is only useful when the read-only
            // SCM query actually returned it. Absent start type or image path
            // cannot prove that restore returned the original service, while
            // an absent WinDivert state carries no identity at all: the
            // production SCM reader returns `ServiceObservation::new(Absent)`
            // (unknown start type, no image path) for a missing service, so
            // identity is required only when the journaled state is present
            // and baseline/restore equality below covers the absent case.
            if entry.windivert != WindivertState::Absent
                && matches!(
                    entry.step,
                    JournalStep::PreWindow | JournalStep::AfterInstall | JournalStep::Restore
                )
            {
                if entry.start_type.is_none() {
                    return Err(invalid(format!(
                        "{} must record the WinDivert start type",
                        entry.step.as_str()
                    )));
                }
                if entry.raw_start_type.is_none() {
                    return Err(invalid(format!(
                        "{} must record the WinDivert raw start type",
                        entry.step.as_str()
                    )));
                }
                if entry
                    .image_path
                    .as_deref()
                    .is_none_or(|path| path.is_empty() || !is_ascii_text(path))
                {
                    return Err(invalid(format!(
                        "{} must record the WinDivert image path",
                        entry.step.as_str()
                    )));
                }
            }
        }
        let (Some(before), Some(after)) = (&self.status_before, &self.status_after) else {
            return Err(invalid(
                "a passing window must carry status samples before and after the probe",
            ));
        };
        for (label, sample) in [("status_before", before), ("status_after", after)] {
            if !sample.is_attached() {
                return Err(invalid(format!("{label} must report an attached pipeline")));
            }
            if sample.state != STATUS_STATE_RUNNING {
                return Err(invalid(format!(
                    "{label} state '{}' is not running",
                    sanitize(&sample.state)
                )));
            }
            if !sample.applied {
                return Err(invalid(format!("{label} must report applied=true")));
            }
            if sample.fatal {
                return Err(invalid(format!("{label} reports a fatal pipeline")));
            }
            if Some(sample.config_version) != self.config_version {
                return Err(invalid(format!(
                    "{label} config version {} does not match the run ({})",
                    sample.config_version,
                    self.config_version
                        .map_or_else(|| "absent".to_owned(), |version| version.to_string())
                )));
            }
            if sample.service != STATUS_SERVICE_NAME {
                return Err(invalid(format!(
                    "{label} service '{}' is not {STATUS_SERVICE_NAME}",
                    sanitize(&sample.service)
                )));
            }
        }
        // The real status document only carries touched counters
        // (`pipeline.direct`, `pipeline.packets`); absent keys read as zero,
        // so the pass gate sums exactly those two.
        // Phase-2 residual: an advancing sum is necessary but not causal proof
        // that the probe caused the traffic. Ambient traffic between the two
        // samples can satisfy it. Phase 2 must bind the probe to a dedicated
        // counter/filter or isolate the loopback path; this scope only proves
        // the evidence arithmetic, never that a live probe ran.
        let packets_delta = after
            .counter("pipeline.packets")
            .saturating_sub(before.counter("pipeline.packets"));
        let direct_delta = after
            .counter("pipeline.direct")
            .saturating_sub(before.counter("pipeline.direct"));
        if packets_delta + direct_delta == 0 {
            return Err(invalid(
                "pipeline.packets + pipeline.direct did not advance between status_before and status_after",
            ));
        }
        let sequence = JournalStep::required_sequence();
        if self.transitions.len() != sequence.len() {
            return Err(invalid(format!(
                "a passing window needs {} journal steps, got {}",
                sequence.len(),
                self.transitions.len()
            )));
        }
        for (entry, expected) in self.transitions.iter().zip(sequence) {
            if entry.step != expected {
                return Err(invalid(format!(
                    "journal step '{}' must be '{}'",
                    entry.step.as_str(),
                    expected.as_str()
                )));
            }
        }
        let baseline = &self.transitions[0];
        let restored = &self.transitions[sequence.len() - 1];
        // Install must leave the driver untouched: the after-install
        // observation equals the pre-window baseline (state, start type, raw
        // start type and image path). The orchestrator fails a window on any
        // difference; this gate repeats the rule so an edited or foreign
        // evidence document cannot hide a driver change behind a green
        // status pass.
        let after_install = &self.transitions[1];
        if after_install.windivert != baseline.windivert
            || !after_install
                .observation()
                .config_matches(&baseline.observation())
        {
            return Err(invalid(format!(
                "WinDivert changed during install: after_install is '{}' ({} / '{}'), baseline '{}' ({} / '{}')",
                after_install.windivert,
                after_install
                    .start_type
                    .map_or("unknown", ServiceStartType::as_str),
                after_install.image_path.as_deref().unwrap_or("absent"),
                baseline.windivert,
                baseline.start_type.map_or("unknown", ServiceStartType::as_str),
                baseline.image_path.as_deref().unwrap_or("absent"),
            )));
        }
        if baseline.windivert != restored.windivert {
            return Err(invalid(format!(
                "WinDivert state was '{}' before the window and '{}' after restore",
                baseline.windivert, restored.windivert
            )));
        }
        if baseline.start_type != restored.start_type
            || baseline.raw_start_type != restored.raw_start_type
            || baseline.image_path != restored.image_path
        {
            return Err(invalid(format!(
                "WinDivert service config changed: start type '{}' -> '{}', image path '{}' -> '{}'",
                baseline.start_type.map_or("unknown", ServiceStartType::as_str),
                restored.start_type.map_or("unknown", ServiceStartType::as_str),
                baseline.image_path.as_deref().unwrap_or("absent"),
                restored.image_path.as_deref().unwrap_or("absent")
            )));
        }
        // The restore record is the auditable proof that a foreign driver was
        // compared with the journal after cleanup and, when its state had
        // changed, returned to it. A refusal or a failed start/stop can never
        // produce a pass even if a later read happened to look right.
        let Some(restore) = &self.restore else {
            return Err(invalid(
                "a passing window must carry the foreign WinDivert restore record",
            ));
        };
        if restore.service != WINDIVERT_SERVICE_NAME {
            return Err(invalid(format!(
                "restore record names service '{}'; expected '{WINDIVERT_SERVICE_NAME}'",
                sanitize(&restore.service)
            )));
        }
        if !matches!(
            restore.action,
            RestoreAction::None
                | RestoreAction::Start
                | RestoreAction::Stop
                | RestoreAction::Delete
        ) {
            return Err(invalid(format!(
                "restore action '{}' cannot pass a window",
                restore.action.as_str()
            )));
        }
        // A verified delete is only meaningful for a clean machine: the
        // window may only delete a service it could have created, and the
        // baseline proves whether such a service may exist.
        if restore.action == RestoreAction::Delete && baseline.windivert != WindivertState::Absent {
            return Err(invalid(
                "restore action 'delete' requires an absent pre-window baseline",
            ));
        }
        if let Some(error) = &restore.error {
            return Err(invalid(format!(
                "restore recorded an error: {}",
                sanitize(error)
            )));
        }
        let baseline_observation = baseline.observation();
        if !restore.matches_baseline(&baseline_observation) {
            return Err(invalid(format!(
                "restore left the service at '{}' ({} / '{}'); the journal baseline is '{}' ({} / '{}')",
                restore.after.state,
                restore.after.start_type,
                restore.after.image_path.as_deref().unwrap_or("absent"),
                baseline.windivert,
                baseline.start_type.map_or("unknown", ServiceStartType::as_str),
                baseline.image_path.as_deref().unwrap_or("absent"),
            )));
        }
        let final_config_agrees = restored.windivert == WindivertState::Absent
            || (Some(restore.after.start_type) == restored.start_type
                && restore.after.raw_start_type == restored.raw_start_type
                && restore.after.image_path == restored.image_path);
        if restore.after.state != restored.windivert || !final_config_agrees {
            return Err(invalid(
                "the restore record and the final journal step disagree",
            ));
        }
        // Post-cleanup residue: the service, the install record and both
        // product roots must be gone unless the uninstall report preserved
        // foreign or modified files, and every remaining piece of residue must
        // be explained by those entries. `CleanupObservation::check` is the
        // single gate used by the orchestrator and by this pass shape.
        let Some(cleanup) = &self.cleanup else {
            return Err(invalid(
                "a passing window must carry the post-cleanup residue observation",
            ));
        };
        cleanup.check().map_err(invalid)?;
        Ok(())
    }

    fn validate_fail(&self) -> Result<(), EvidenceError> {
        match &self.failure {
            Some(message) if !message.is_empty() && is_ascii_text(message) => Ok(()),
            Some(_) => Err(invalid("failure text must be non-empty ASCII")),
            None => Err(invalid("a failed window must carry a failure message")),
        }
    }
}

fn validate_snapshot(label: &str, sample: &StatusSnapshot) -> Result<(), EvidenceError> {
    for (field, value) in [
        ("service", sample.service.as_str()),
        ("state", sample.state.as_str()),
        ("pipeline", sample.pipeline.as_str()),
    ] {
        if value.is_empty() || !is_ascii_text(value) {
            return Err(invalid(format!(
                "{label} {field} must be non-empty ASCII text"
            )));
        }
    }
    if let Some(filter_id) = sample.filter_id.as_deref() {
        if !valid_token(filter_id, MAX_FILTER_ID_BYTES, b".:-") {
            return Err(invalid(format!("{label} filter_id is not a valid token")));
        }
    }
    Ok(())
}

fn valid_token(value: &str, maximum: usize, extra: &[u8]) -> bool {
    if value.is_empty() || value.len() > maximum {
        return false;
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn invalid(message: impl Into<String>) -> EvidenceError {
    EvidenceError(sanitize(&message.into()))
}

/// Evidence or staging failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceError(String);

impl EvidenceError {
    /// ASCII message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for EvidenceError {}

impl From<String> for EvidenceError {
    fn from(message: String) -> Self {
        invalid(message)
    }
}

impl From<&str> for EvidenceError {
    fn from(message: &str) -> Self {
        invalid(message)
    }
}

/// Exclusive staging directory factory.
///
/// Production creates both directories with a protected DACL; tests may use a
/// plain factory, but both must refuse an existing path.
pub trait StagingFactory {
    /// Creates or validates the output directory and creates the exclusive
    /// staging child.
    ///
    /// # Errors
    ///
    /// Returns [EvidenceError] when a directory exists, is not a plain
    /// directory, or cannot be created.
    fn open(&self, output_dir: &Path, name: &str) -> Result<PathBuf, EvidenceError>;
}

/// Production staging factory with a protected DACL: owner Administrators,
/// full control for SYSTEM and Administrators, file-read for Users
/// (`STAGING_ROOT_SDDL`: `O:BA`, `BU:FR`). No write ACE is granted to the
/// operator, so a swap after staging cannot come from the same unprivileged
/// shell.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProtectedStaging;

#[cfg(windows)]
impl StagingFactory for ProtectedStaging {
    fn open(&self, output_dir: &Path, name: &str) -> Result<PathBuf, EvidenceError> {
        validate_staging_name(name)?;
        check_use_path(output_dir, "the window output directory").map_err(invalid)?;
        check_use_path(&output_dir.join(name), "the window staging directory").map_err(invalid)?;
        // Task 15 staging policy (`STAGING_ROOT_SDDL`, `O:BA`, `BU:FR`):
        // Administrators own both directories, SYSTEM and Administrators
        // keep full control, and Users get file-read only. The operator's
        // own account has no write ACE, so a swap after staging cannot come
        // from the same unprivileged shell.
        let sddl = adpi_win::installer_windows::STAGING_ROOT_SDDL;
        adpi_win::installer_windows::create_secured_directory(output_dir, sddl).map_err(
            |error| {
                invalid(format!(
                    "cannot create protected output directory '{}': {error}",
                    display_path(output_dir)
                ))
            },
        )?;
        let staging = output_dir.join(name);
        adpi_win::installer_windows::create_secured_directory(&staging, sddl).map_err(|error| {
            invalid(format!(
                "cannot create protected staging directory '{}': {error}",
                display_path(&staging)
            ))
        })?;
        revalidate_use_path(&staging, "the window staging directory").map_err(invalid)?;
        Ok(staging)
    }
}

fn validate_staging_name(name: &str) -> Result<(), EvidenceError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(invalid("staging name is empty or a parent component"));
    }
    if name.len() > 128 {
        return Err(invalid("staging name is longer than 128 bytes"));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid(
            "staging name contains a character outside [A-Za-z0-9_-]",
        ));
    }
    Ok(())
}

/// Exclusive evidence directory.
#[derive(Clone, Debug)]
pub struct EvidenceStore {
    staging: PathBuf,
    window_id: String,
    nonce: String,
}

impl EvidenceStore {
    /// Creates the output directory if needed and the exclusive staging child.
    ///
    /// The staging name is derived from the window id and nonce so a pending
    /// file can only be published as final for the run that created it.
    ///
    /// # Errors
    ///
    /// Returns [EvidenceError] when the directory already exists or cannot be
    /// created with the requested protection.
    pub fn open(
        output_dir: &Path,
        window_id: &str,
        nonce: &str,
        factory: &dyn StagingFactory,
    ) -> Result<Self, EvidenceError> {
        let name = format!("{window_id}-{nonce}");
        validate_staging_name(&name)?;
        let staging = factory.open(output_dir, &name)?;
        Ok(Self {
            staging,
            window_id: window_id.to_owned(),
            nonce: nonce.to_owned(),
        })
    }

    /// Staging directory.
    #[must_use]
    pub fn staging_dir(&self) -> &Path {
        &self.staging
    }

    /// Pending evidence path.
    #[must_use]
    pub fn pending_path(&self) -> PathBuf {
        self.staging.join(EVIDENCE_PENDING_FILE)
    }

    /// Final evidence path.
    #[must_use]
    pub fn final_path(&self) -> PathBuf {
        self.staging.join(EVIDENCE_FINAL_FILE)
    }

    /// Dry-run evidence path: the only published artifact of a rehearsal.
    #[must_use]
    pub fn dryrun_path(&self) -> PathBuf {
        self.staging.join(EVIDENCE_DRYRUN_FILE)
    }

    /// Writes pending evidence with `create_new`.
    ///
    /// # Errors
    ///
    /// Returns [EvidenceError] when validation fails, the file already exists,
    /// serialization produces non-ASCII bytes or the write fails.
    pub fn write_pending(&self, evidence: &Evidence) -> Result<PathBuf, EvidenceError> {
        evidence.validate()?;
        let mut bytes = serde_json::to_vec_pretty(evidence)
            .map_err(|error| invalid(format!("cannot serialize evidence: {error}")))?;
        bytes.push(b'\n');
        if !bytes.is_ascii() {
            return Err(invalid("serialized evidence is not ASCII"));
        }
        let path = self.pending_path();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                invalid(format!("cannot create '{}': {error}", display_path(&path)))
            })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| invalid(format!("cannot write '{}': {error}", display_path(&path))))?;
        Ok(path)
    }

    /// Rewrites the pending document after each transition.
    ///
    /// Unlike `write_pending` this replaces the existing pending file so an
    /// interrupted window always leaves the most recent observed state on
    /// disk. The file stays inside the exclusive staging directory and is
    /// never published: only `publish_pass` renames it to final.
    ///
    /// # Errors
    ///
    /// Returns `EvidenceError` when validation, serialization or the write
    /// fails.
    pub fn overwrite_pending(&self, evidence: &Evidence) -> Result<PathBuf, EvidenceError> {
        evidence.validate()?;
        let mut bytes = serde_json::to_vec_pretty(evidence)
            .map_err(|error| invalid(format!("cannot serialize evidence: {error}")))?;
        bytes.push(b'\n');
        if !bytes.is_ascii() {
            return Err(invalid("serialized evidence is not ASCII"));
        }
        let path = self.pending_path();
        // Publish through a sibling temporary and a rename: a crash or a full
        // disk mid-write must keep the previous journal, not truncate it.
        let temporary = path.with_extension("json.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)
            .map_err(|error| {
                invalid(format!(
                    "cannot rewrite '{}': {error}",
                    display_path(&temporary)
                ))
            })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| {
                invalid(format!(
                    "cannot write '{}': {error}",
                    display_path(&temporary)
                ))
            })?;
        drop(file);
        std::fs::rename(&temporary, &path).map_err(|error| {
            invalid(format!("cannot replace '{}': {error}", display_path(&path)))
        })?;
        Ok(path)
    }

    /// Writes the SHA-256 digest sidecar and then renames validated passing
    /// evidence from pending to final.
    ///
    /// The pending document must validate as a pass and belong to the window
    /// id and nonce this store was opened for; an existing final file or
    /// digest sidecar is never overwritten. The digest is computed from the
    /// pending bytes and the sidecar is created before the rename, so a
    /// crash can leave a sidecar without final but never a final without
    /// its sidecar: an observable final file always implies its sidecar.
    /// The rename preserves the bytes, so the sidecar describes the
    /// published file.
    ///
    /// # Errors
    ///
    /// Returns [EvidenceError] when pending is missing or torn (reported as
    /// stale or unreadable, distinct from a genuine failed-evidence refusal),
    /// does not validate as a pass, belongs to another run, final already
    /// exists, or the digest cannot be hashed or written.
    pub fn publish_pass(
        &self,
        binding: &RunBinding<'_>,
        hasher: &dyn FileHasher,
    ) -> Result<PathBuf, EvidenceError> {
        let final_path = self.final_path();
        if fs::symlink_metadata(&final_path).is_ok() {
            return Err(invalid(format!(
                "refusing to overwrite existing final evidence '{}'",
                display_path(&final_path)
            )));
        }
        let digest_path = self.staging.join(EVIDENCE_FINAL_DIGEST_FILE);
        if fs::symlink_metadata(&digest_path).is_ok() {
            return Err(invalid(format!(
                "refusing to overwrite existing evidence digest '{}'",
                display_path(&digest_path)
            )));
        }
        let pending = self.pending_path();
        let bytes = fs::read(&pending).map_err(|error| {
            invalid(format!(
                "pending evidence is stale or unreadable and cannot be published as final: cannot read '{}': {error}",
                display_path(&pending)
            ))
        })?;
        let evidence: Evidence = serde_json::from_slice(&bytes).map_err(|error| {
            invalid(format!(
                "pending evidence is stale or unreadable and cannot be published as final: cannot parse: {error}"
            ))
        })?;
        if evidence.mode != RunMode::Live {
            return Err(invalid(
                "refusing to publish dry-run evidence as final; a rehearsal publishes only a dry-run artifact",
            ));
        }
        evidence.validate_bound(binding)?;
        if evidence.outcome != Outcome::Pass {
            return Err(invalid("refusing to publish failed evidence as final"));
        }
        if evidence.window_id != self.window_id || evidence.nonce != self.nonce {
            return Err(invalid(
                "pending evidence does not belong to this window and nonce",
            ));
        }
        let digest = hasher
            .sha256_file(&pending)
            .map_err(|error| invalid(format!("cannot hash published evidence: {error}")))?;
        if digest.len() != HASH_HEX_LEN || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("published evidence digest is not SHA-256 hex"));
        }
        let mut sidecar = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&digest_path)
            .map_err(|error| {
                invalid(format!(
                    "cannot create evidence digest '{}': {error}",
                    display_path(&digest_path)
                ))
            })?;
        let line = format!("{}  {}\n", digest.to_ascii_lowercase(), EVIDENCE_FINAL_FILE);
        sidecar
            .write_all(line.as_bytes())
            .and_then(|()| sidecar.sync_all())
            .map_err(|error| {
                invalid(format!(
                    "cannot write evidence digest '{}': {error}",
                    display_path(&digest_path)
                ))
            })?;
        drop(sidecar);
        fs::rename(&pending, &final_path).map_err(|error| {
            invalid(format!(
                "cannot publish '{}': {error}",
                display_path(&final_path)
            ))
        })?;
        Ok(final_path)
    }

    /// Writes the SHA-256 digest sidecar and then renames validated passing
    /// rehearsal evidence from pending to the dry-run artifact.
    ///
    /// Only evidence produced in dry-run mode publishes here: a live-mode
    /// document is refused even when it validates, so a rehearsal artifact
    /// can never be mistaken for a live pass. The digest-before-rename
    /// ordering gives the same crash guarantee as the final publish: an
    /// observable dry-run file always implies its sidecar.
    ///
    /// # Errors
    ///
    /// Returns [EvidenceError] when pending is missing or torn, carries a
    /// live mode or a failed outcome, belongs to another run, the dry-run
    /// artifact already exists, or the digest cannot be hashed or written.
    pub fn publish_dryrun(
        &self,
        binding: &RunBinding<'_>,
        hasher: &dyn FileHasher,
    ) -> Result<PathBuf, EvidenceError> {
        let dryrun_path = self.dryrun_path();
        if fs::symlink_metadata(&dryrun_path).is_ok() {
            return Err(invalid(format!(
                "refusing to overwrite existing dry-run evidence '{}'",
                display_path(&dryrun_path)
            )));
        }
        let digest_path = self.staging.join(EVIDENCE_DRYRUN_DIGEST_FILE);
        if fs::symlink_metadata(&digest_path).is_ok() {
            return Err(invalid(format!(
                "refusing to overwrite existing dry-run evidence digest '{}'",
                display_path(&digest_path)
            )));
        }
        let pending = self.pending_path();
        let bytes = fs::read(&pending).map_err(|error| {
            invalid(format!(
                "pending evidence is stale or unreadable and cannot be published as dry-run: cannot read '{}': {error}",
                display_path(&pending)
            ))
        })?;
        let evidence: Evidence = serde_json::from_slice(&bytes).map_err(|error| {
            invalid(format!(
                "pending evidence is stale or unreadable and cannot be published as dry-run: cannot parse: {error}"
            ))
        })?;
        if evidence.mode != RunMode::DryRun {
            return Err(invalid(
                "refusing to publish live evidence as a dry-run artifact",
            ));
        }
        evidence.validate_bound(binding)?;
        if evidence.outcome != Outcome::Pass {
            return Err(invalid("refusing to publish failed evidence as dry-run"));
        }
        if evidence.window_id != self.window_id || evidence.nonce != self.nonce {
            return Err(invalid(
                "pending evidence does not belong to this window and nonce",
            ));
        }
        let digest = hasher
            .sha256_file(&pending)
            .map_err(|error| invalid(format!("cannot hash published evidence: {error}")))?;
        if digest.len() != HASH_HEX_LEN || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("published evidence digest is not SHA-256 hex"));
        }
        let mut sidecar = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&digest_path)
            .map_err(|error| {
                invalid(format!(
                    "cannot create evidence digest '{}': {error}",
                    display_path(&digest_path)
                ))
            })?;
        let line = format!(
            "{}  {}\n",
            digest.to_ascii_lowercase(),
            EVIDENCE_DRYRUN_FILE
        );
        sidecar
            .write_all(line.as_bytes())
            .and_then(|()| sidecar.sync_all())
            .map_err(|error| {
                invalid(format!(
                    "cannot write evidence digest '{}': {error}",
                    display_path(&digest_path)
                ))
            })?;
        drop(sidecar);
        fs::rename(&pending, &dryrun_path).map_err(|error| {
            invalid(format!(
                "cannot publish '{}': {error}",
                display_path(&dryrun_path)
            ))
        })?;
        Ok(dryrun_path)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        CliCommandRecord, Counters, Evidence, EvidenceStore, JournalStep, Outcome, RestoreAction,
        RestoreOutcome, RunMode, StagingFactory, Transition, CLI_COMMAND_SEQUENCE,
        EVIDENCE_DRYRUN_DIGEST_FILE, EVIDENCE_DRYRUN_FILE, EVIDENCE_FINAL_DIGEST_FILE,
    };
    use crate::hash::FileHasher;
    use crate::state::{
        ServiceObservation, ServiceStartType, WindivertState, WINDIVERT_SERVICE_NAME,
    };

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// Test hasher: the sidecar is checked for exact agreement with whatever
    /// the injected hasher reports, never with a hard-coded digest.
    struct FixedHasher(&'static str);

    impl FileHasher for FixedHasher {
        fn sha256_file(&self, _path: &Path) -> Result<String, String> {
            Ok(self.0.to_owned())
        }
    }

    struct PlainStaging;

    impl StagingFactory for PlainStaging {
        fn open(&self, output_dir: &Path, name: &str) -> Result<PathBuf, super::EvidenceError> {
            super::validate_staging_name(name)?;
            match fs::symlink_metadata(output_dir) {
                Ok(_) => return Err(super::invalid("output already exists")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(output_dir)
                        .map_err(|error| super::invalid(format!("output: {error}")))?;
                }
                Err(error) => {
                    return Err(super::invalid(format!("output: {error}")));
                }
            }
            let staging = output_dir.join(name);
            fs::create_dir(&staging)
                .map_err(|error| super::invalid(format!("staging: {error}")))?;
            Ok(staging)
        }
    }

    fn temp_root() -> PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "adpi-window-evidence-{}-{unique}",
            std::process::id()
        ))
    }

    fn running_observation() -> ServiceObservation {
        ServiceObservation {
            state: WindivertState::Running,
            start_type: ServiceStartType::System,
            image_path: Some("C:\\Windows\\System32\\drivers\\WinDivert64.sys".to_owned()),
            raw_start_type: Some(1),
        }
    }

    fn passing_restore() -> RestoreOutcome {
        RestoreOutcome {
            service: WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: running_observation(),
            after: running_observation(),
            attempts: 0,
            error: None,
        }
    }

    fn transitions() -> Vec<Transition> {
        [
            (JournalStep::PreWindow, WindivertState::Running),
            (JournalStep::AfterInstall, WindivertState::Running),
            (JournalStep::AfterStart, WindivertState::Running),
            (JournalStep::AfterStop, WindivertState::Running),
            (JournalStep::Restore, WindivertState::Running),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (step, state))| {
            let mut observed = running_observation();
            observed.state = state;
            Transition::from_observation(step, &observed, 10 + index as u64)
        })
        .collect()
    }

    fn passing_counters() -> Counters {
        Counters {
            probe_exit_code: Some(0),
            cli_commands: 6,
            total_processes: 1,
            ..Counters::default()
        }
    }

    fn probe_args() -> Vec<String> {
        vec![
            "--proto".to_owned(),
            "=https".to_owned(),
            "https://example.com".to_owned(),
        ]
    }

    fn record(step: &str) -> CliCommandRecord {
        CliCommandRecord {
            step: step.to_owned(),
            exit_code: Some(0),
            wall_ms: 1,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    fn commands() -> Vec<CliCommandRecord> {
        let mut commands: Vec<CliCommandRecord> = CLI_COMMAND_SEQUENCE
            .iter()
            .map(|step| record(step))
            .collect();
        commands.insert(2, record(super::STATUS_COMMAND_STEP));
        commands.insert(3, record(super::STATUS_COMMAND_STEP));
        commands
    }

    fn passing_install() -> super::InstallReportSummary {
        super::InstallReportSummary {
            install_root: "C:/ProgramData/AdaptiveDPI".to_owned(),
            data_root: "C:/Program Files/AdaptiveDPI".to_owned(),
            state: "stopped".to_owned(),
        }
    }

    fn passing() -> Evidence {
        Evidence {
            schema_version: super::EVIDENCE_SCHEMA_VERSION,
            mode: RunMode::Live,
            window_id: "window-1".to_owned(),
            nonce: NONCE.to_owned(),
            commit: COMMIT.to_owned(),
            binary_sha256: HASH.to_owned(),
            cli_sha256: HASH.to_owned(),
            probe_sha256: HASH.to_owned(),
            windivert_zip_sha256: HASH.to_owned(),
            controller_path: r"C:\Staging\adpi-window.exe".to_owned(),
            controller_sha256: OTHER_HASH.to_owned(),
            controller_manifest_sha256: HASH.to_owned(),
            controller_manifest_commit: COMMIT.to_owned(),
            config_version: Some(3),
            filter_id: Some("filter-1".to_owned()),
            probe_args: probe_args(),
            outcome: Outcome::Pass,
            failure: None,
            started_unix_ms: 10,
            finished_unix_ms: 20,
            counters: passing_counters(),
            install: Some(passing_install()),
            status_before: Some(passing_snapshot()),
            status_after: Some(passing_after_snapshot()),
            commands: commands(),
            transitions: transitions(),
            restore: Some(passing_restore()),
            cleanup: Some(super::CleanupObservation::default()),
        }
    }

    fn failing() -> Evidence {
        let mut evidence = passing();
        evidence.outcome = Outcome::Fail;
        evidence.failure = Some("probe timed out".to_owned());
        evidence.install = None;
        evidence.status_before = None;
        evidence.status_after = None;
        evidence.counters.cli_commands = 1;
        evidence.commands = commands()[..1].to_vec();
        evidence
    }

    fn passing_snapshot() -> super::StatusSnapshot {
        super::StatusSnapshot {
            service: "AdaptiveDPI".to_owned(),
            state: "running".to_owned(),
            pipeline: "attached".to_owned(),
            applied: true,
            fatal: false,
            config_version: 3,
            filter_id: None,
            success: 10,
            failure: 1,
            fail_open: 0,
            queue_drops: 1,
            strategy_switches: 0,
            // The real document only carries touched counters
            // (`pipeline.direct`, `pipeline.packets`); `injected` is
            // deliberately absent here and reads as zero.
            counters: BTreeMap::from([
                ("pipeline.direct".to_owned(), 9),
                ("pipeline.packets".to_owned(), 11),
            ]),
        }
    }

    fn passing_after_snapshot() -> super::StatusSnapshot {
        let mut snapshot = passing_snapshot();
        snapshot.counters.insert("pipeline.direct".to_owned(), 14);
        snapshot.counters.insert("pipeline.packets".to_owned(), 12);
        snapshot
    }

    fn binding<'a>(args: &'a [String]) -> super::RunBinding<'a> {
        super::RunBinding {
            mode: RunMode::Live,
            window_id: "window-1",
            nonce: NONCE,
            config_version: Some(3),
            filter_id: Some("filter-1"),
            probe_args: args,
            commit: COMMIT,
            binary_sha256: HASH,
            cli_sha256: HASH,
            probe_sha256: HASH,
            windivert_zip_sha256: HASH,
            controller_path: r"C:\Staging\adpi-window.exe",
            controller_sha256: OTHER_HASH,
            controller_manifest_sha256: HASH,
            controller_manifest_commit: COMMIT,
        }
    }

    #[test]
    fn pass_evidence_validates_and_fail_needs_a_message() {
        let mut evidence = failing();
        evidence.failure = None;
        assert!(evidence
            .validate()
            .expect_err("missing failure")
            .message()
            .contains("failure"));

        let mut evidence = passing();
        evidence.counters.active_processes_at_close = 1;
        assert!(evidence
            .validate()
            .expect_err("survivor")
            .message()
            .contains("no probe process"));
    }

    #[test]
    fn pass_binds_run_inputs_and_counts() {
        assert!(passing().validate_bound(&binding(&probe_args())).is_ok());

        for mutate in [
            "mode",
            "window",
            "nonce",
            "config_version",
            "filter_id",
            "commands_count",
            "processes",
            "monotonic",
            "install",
            "probe_args",
            "commands",
            "running",
            "commit",
            "binary_hash",
            "cli_hash",
            "probe_hash",
            "zip_hash",
            "controller_path",
            "controller_hash",
            "controller_manifest",
            "manifest_commit",
            "exit_code",
            "status_missing",
            "status_detached",
            "status_config",
            "status_service",
            "status_empty_state",
            "status_journal",
            "window_dot",
        ] {
            let mut evidence = passing();
            let needle = match mutate {
                "mode" => {
                    evidence.mode = RunMode::DryRun;
                    "evidence mode does not match the run"
                }
                "window" => {
                    evidence.window_id = "window-2".to_owned();
                    "window_id"
                }
                "nonce" => {
                    evidence.nonce = "ffffffffffffffffffffffffffffffff".to_owned();
                    "nonce"
                }
                "config_version" => {
                    evidence.config_version = Some(4);
                    "config version"
                }
                "filter_id" => {
                    evidence.filter_id = Some("filter-2".to_owned());
                    "evidence filter_id does not match the run"
                }
                "commands_count" => {
                    evidence.counters.cli_commands = 3;
                    "do not match cli_commands"
                }
                "processes" => {
                    evidence.counters.total_processes = 0;
                    "at least one probe process"
                }
                "monotonic" => {
                    evidence.transitions[2].unix_ms = 1;
                    "non-decreasing"
                }
                "install" => {
                    evidence.install = None;
                    "install report"
                }
                "probe_args" => {
                    evidence.probe_args = vec!["--proto".to_owned()];
                    "probe_args do not match"
                }
                "commands" => {
                    evidence.commands[1].step = "stop".to_owned();
                    "duplicate CLI command"
                }
                "running" => {
                    evidence.transitions[2].windivert = WindivertState::Absent;
                    "must be running"
                }
                "commit" => {
                    evidence.commit = "ffffffffffffffffffffffffffffffffffffffff".to_owned();
                    "commit"
                }
                "binary_hash" => {
                    evidence.binary_sha256 = "f".repeat(64);
                    "binary_sha256"
                }
                "cli_hash" => {
                    evidence.cli_sha256 = "f".repeat(64);
                    "cli_sha256"
                }
                "probe_hash" => {
                    evidence.probe_sha256 = "f".repeat(64);
                    "probe_sha256"
                }
                "zip_hash" => {
                    evidence.windivert_zip_sha256 = "f".repeat(64);
                    "windivert_zip_sha256"
                }
                "controller_path" => {
                    evidence.controller_path = r"C:\Other\adpi-window.exe".to_owned();
                    "controller_path does not match"
                }
                "controller_hash" => {
                    evidence.controller_sha256 = "f".repeat(64);
                    "controller_sha256"
                }
                "controller_manifest" => {
                    evidence.controller_manifest_sha256 = "f".repeat(64);
                    "controller_manifest_sha256"
                }
                "manifest_commit" => {
                    evidence.controller_manifest_commit =
                        "ffffffffffffffffffffffffffffffffffffffff".to_owned();
                    "controller manifest commit does not match the run commit"
                }
                "exit_code" => {
                    evidence.commands[0].exit_code = Some(1);
                    "requires exit code 0 for lifecycle command 'install'"
                }
                "status_missing" => {
                    evidence.status_after = None;
                    "status samples before and after"
                }
                "status_detached" => {
                    evidence.status_before.as_mut().expect("before").pipeline =
                        "control_only".to_owned();
                    "attached pipeline"
                }
                "status_config" => {
                    evidence
                        .status_before
                        .as_mut()
                        .expect("before")
                        .config_version = 9;
                    "config version"
                }
                "status_service" => {
                    evidence.status_before.as_mut().expect("before").service = "Other".to_owned();
                    "is not AdaptiveDPI"
                }
                "status_empty_state" => {
                    evidence.status_before.as_mut().expect("before").state = String::new();
                    "status_before state must be non-empty ASCII text"
                }
                "status_journal" => {
                    evidence
                        .commands
                        .retain(|command| command.step != super::STATUS_COMMAND_STEP);
                    evidence.counters.cli_commands = 4;
                    "at least two status samples in the command journal"
                }
                _ => {
                    evidence.window_id = "window.1".to_owned();
                    "window_id is not a valid token"
                }
            };
            assert!(
                evidence
                    .validate_bound(&binding(&probe_args()))
                    .expect_err(mutate)
                    .message()
                    .contains(needle),
                "mutation {mutate} must be rejected"
            );
        }
    }

    #[test]
    fn pass_requires_the_full_journal_and_restore() {
        let mut evidence = passing();
        evidence.transitions.pop();
        assert!(evidence
            .validate()
            .expect_err("short journal")
            .message()
            .contains("journal steps"));

        let mut evidence = passing();
        evidence.transitions[4].windivert = WindivertState::Absent;
        assert!(evidence
            .validate()
            .expect_err("restore mismatch")
            .message()
            .contains("before the window"));
    }

    #[test]
    fn pass_requires_install_to_leave_the_driver_and_service_alone() {
        // The install contract pins a registered but stopped service; a
        // report that claims it is running means the command did more than
        // install and cannot back a pass.
        let mut evidence = passing();
        evidence.install.as_mut().expect("install").state = "running".to_owned();
        assert!(evidence
            .validate()
            .expect_err("running install state")
            .message()
            .contains("allowlisted post-install state"));

        // `installed` is the accepted compatibility spelling of the same
        // post-install state.
        let mut evidence = passing();
        evidence.install.as_mut().expect("install").state = "installed".to_owned();
        evidence
            .validate()
            .expect("the installed spelling must still pass");

        // Install must not change the driver: the after-install observation
        // equals the pre-window baseline.
        let mut evidence = passing();
        evidence.transitions[1].windivert = WindivertState::NotRunning;
        assert!(evidence
            .validate()
            .expect_err("driver stopped during install")
            .message()
            .contains("changed during install"));

        let mut evidence = passing();
        evidence.transitions[1].image_path = Some(r"C:\Foreign\WinDivert64.sys".to_owned());
        assert!(evidence
            .validate()
            .expect_err("driver image changed during install")
            .message()
            .contains("changed during install"));

        let mut evidence = passing();
        evidence.transitions[1].raw_start_type = Some(2);
        assert!(evidence
            .validate()
            .expect_err("driver start type changed during install")
            .message()
            .contains("changed during install"));
    }

    #[test]
    fn pass_requires_a_clean_restore_record() {
        let mut evidence = passing();
        evidence.restore = None;
        assert!(evidence
            .validate()
            .expect_err("missing restore record")
            .message()
            .contains("restore record"));

        // A refusal (for example a replaced foreign driver) must never pass.
        let mut evidence = passing();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.action = RestoreAction::Refused;
        restore.error = Some("the service config changed".to_owned());
        assert!(evidence
            .validate()
            .expect_err("refused restore")
            .message()
            .contains("cannot pass"));

        // A successful start after the window stopped a foreign driver passes.
        let mut evidence = passing();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.action = RestoreAction::Start;
        restore.attempts = 3;
        restore.before.state = WindivertState::NotRunning;
        evidence
            .validate()
            .expect("a started foreign service matching the journal must pass");

        // A restore that ended somewhere else than the journal must fail even
        // when the final transition was rewritten to look right.
        let mut evidence = passing();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.action = RestoreAction::Start;
        restore.after.state = WindivertState::NotRunning;
        assert!(evidence
            .validate()
            .expect_err("restore mismatch")
            .message()
            .contains("restore left the service"));
    }

    #[test]
    fn verified_delete_passes_for_an_absent_baseline() {
        // A clean machine whose window-created service was verified and
        // deleted: the journal runs Absent -> Absent -> Running -> Absent ->
        // Absent and the restore record carries the Delete action.
        let absent = || super::ServiceObservation::new(WindivertState::Absent);
        let mut evidence = passing();
        let steps = [
            JournalStep::PreWindow,
            JournalStep::AfterInstall,
            JournalStep::AfterStart,
            JournalStep::AfterStop,
            JournalStep::Restore,
        ];
        let states = [
            WindivertState::Absent,
            WindivertState::Absent,
            WindivertState::Running,
            WindivertState::Absent,
            WindivertState::Absent,
        ];
        evidence.transitions = steps
            .into_iter()
            .zip(states)
            .enumerate()
            .map(|(index, (step, state))| {
                let mut observed = absent();
                if state == WindivertState::Running {
                    observed = running_observation();
                }
                super::Transition::from_observation(step, &observed, 10 + index as u64)
            })
            .collect();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.action = RestoreAction::Delete;
        restore.attempts = 1;
        restore.before = running_observation();
        restore.after = absent();
        evidence
            .validate()
            .expect("a verified delete of a window-created service must pass");
        evidence
            .validate_bound(&binding(&probe_args()))
            .expect("the delete pass must bind the run");

        // A delete for a present baseline is a contradiction: the window may
        // only delete a service that could not have existed before it.
        let mut evidence = passing();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.action = RestoreAction::Delete;
        restore.after = absent();
        assert!(evidence
            .validate()
            .expect_err("delete with a running baseline")
            .message()
            .contains("absent pre-window baseline"));
    }

    #[test]
    fn controller_manifest_commit_must_match_the_run_commit() {
        let mut evidence = passing();
        evidence.controller_manifest_commit = "ffffffffffffffffffffffffffffffffffffffff".to_owned();
        assert!(evidence
            .validate()
            .expect_err("foreign manifest commit")
            .message()
            .contains("controller manifest commit does not match the run commit"));

        let mut evidence = passing();
        evidence.controller_sha256 = "zz".to_owned();
        assert!(evidence
            .validate()
            .expect_err("malformed controller hash")
            .message()
            .contains("controller_sha256"));
    }

    #[test]
    fn observed_filter_id_is_optional_but_validated() {
        let mut evidence = passing();
        evidence.filter_id = None;
        evidence
            .validate()
            .expect("the shipped status document carries no filter id");

        let mut evidence = passing();
        evidence.filter_id = Some("filter.bad!".to_owned());
        assert!(evidence
            .validate()
            .expect_err("invalid filter id")
            .message()
            .contains("filter_id is not a valid token"));
    }

    #[test]
    fn pass_requires_running_applied_status_samples() {
        let mut evidence = passing();
        evidence.status_before.as_mut().expect("before").state = "paused".to_owned();
        assert!(evidence
            .validate()
            .expect_err("paused service must block a pass")
            .message()
            .contains("is not running"));

        let mut evidence = passing();
        evidence.status_after.as_mut().expect("after").applied = false;
        assert!(evidence
            .validate()
            .expect_err("unapplied pipeline must block a pass")
            .message()
            .contains("applied=true"));
    }

    #[test]
    fn pass_requires_start_type_and_image_path_in_the_identity_journal() {
        for index in [0, 1, 4] {
            let mut evidence = passing();
            evidence.transitions[index].start_type = None;
            let message = evidence
                .validate()
                .expect_err("missing start type")
                .message()
                .to_owned();
            assert!(
                message.contains("must record the WinDivert start type"),
                "{message}"
            );

            let mut evidence = passing();
            evidence.transitions[index].image_path = None;
            let message = evidence
                .validate()
                .expect_err("missing image path")
                .message()
                .to_owned();
            assert!(
                message.contains("must record the WinDivert image path"),
                "{message}"
            );

            let mut evidence = passing();
            evidence.transitions[index].raw_start_type = None;
            let message = evidence
                .validate()
                .expect_err("missing raw start type")
                .message()
                .to_owned();
            assert!(
                message.contains("must record the WinDivert raw start type"),
                "{message}"
            );
        }
    }

    #[test]
    fn pass_accepts_an_absent_windivert_state_without_identity() {
        // A clean machine has no WinDivert service: the production SCM
        // reader returns `ServiceObservation::new(Absent)` (unknown start
        // type, no image path), so identity cannot be required there.
        // Baseline/restore equality still holds (absent at both ends).
        let mut evidence = passing();
        for index in [0, 1, 4] {
            evidence.transitions[index].windivert = WindivertState::Absent;
            evidence.transitions[index].start_type = None;
            evidence.transitions[index].raw_start_type = None;
            evidence.transitions[index].image_path = None;
        }
        let absent = ServiceObservation::new(WindivertState::Absent);
        let restore = evidence.restore.as_mut().expect("restore");
        restore.before = absent.clone();
        restore.after = absent;
        match evidence.validate() {
            Ok(()) => {}
            Err(error) => panic!(
                "absent pre-window/after-install/restore must not require identity: {}",
                error.message()
            ),
        }
    }

    // Present-baseline scope: `passing()` journals Running at pre_window.
    #[test]
    fn pass_requires_running_windivert_after_start() {
        for state in [WindivertState::NotRunning, WindivertState::Absent] {
            let mut evidence = passing();
            evidence.transitions[2].windivert = state;
            let message = evidence
                .validate()
                .expect_err("stopped or absent WinDivert must block a pass")
                .message()
                .to_owned();
            assert!(message.contains("must be running"), "{message}");
        }
    }

    #[test]
    fn absent_baseline_still_requires_running_windivert_after_start() {
        // One rule for every baseline: install never creates the driver
        // service, service start loads it, so after_start must observe SCM
        // Running even on a clean machine. The status pair proves the
        // pipeline; it does not replace the driver-load transition.
        let mut evidence = passing();
        for index in [0, 1, 2, 4] {
            evidence.transitions[index].windivert = WindivertState::Absent;
            evidence.transitions[index].start_type = None;
            evidence.transitions[index].raw_start_type = None;
            evidence.transitions[index].image_path = None;
        }
        let message = evidence
            .validate()
            .expect_err("absent driver at after_start must block a pass")
            .message()
            .to_owned();
        assert!(message.contains("must be running"), "{message}");

        // Running at after_start restores a valid Absent-baseline journal;
        // identity is still not required at the absent steps.
        evidence.transitions[2].windivert = WindivertState::Running;
        let absent = ServiceObservation::new(WindivertState::Absent);
        let restore = evidence.restore.as_mut().expect("restore");
        restore.before = absent.clone();
        restore.after = absent;
        evidence
            .validate()
            .expect("absent baseline with running after_start must validate");
    }

    #[test]
    fn cli_commands_must_be_ordered_unique_and_counted() {
        let mut evidence = passing();
        evidence.commands.swap(0, 4);
        assert!(evidence
            .validate()
            .expect_err("reordered")
            .message()
            .contains("CLI command order"));

        let mut evidence = passing();
        evidence.commands[1].step = "install".to_owned();
        assert!(evidence
            .validate()
            .expect_err("duplicate")
            .message()
            .contains("duplicate CLI command"));

        let mut evidence = passing();
        evidence.commands.pop();
        assert!(evidence
            .validate()
            .expect_err("count")
            .message()
            .contains("do not match cli_commands"));

        let mut evidence = passing();
        evidence.commands[0].stdout = "caf\u{e9}".to_owned();
        assert!(evidence
            .validate()
            .expect_err("non-ascii output")
            .message()
            .contains("capped ASCII"));
    }

    #[test]
    fn window_id_dot_is_rejected_in_evidence() {
        let mut evidence = passing();
        evidence.window_id = "window.1".to_owned();
        assert!(evidence
            .validate()
            .expect_err("dot in window id")
            .message()
            .contains("window_id is not a valid token"));
    }

    #[test]
    fn pending_is_exclusive_and_final_is_created_only_for_pass() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        let evidence = passing();
        let pending = store.write_pending(&evidence).expect("pending");
        assert!(pending.exists());
        store
            .write_pending(&evidence)
            .expect_err("second pending write must fail");
        assert!(!store.final_path().exists());
        let args = probe_args();
        let binding = binding(&args);
        let path = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect("publish");
        assert!(path.exists());
        assert!(!pending.exists());
        let digest = fs::read_to_string(store.staging.join(EVIDENCE_FINAL_DIGEST_FILE))
            .expect("digest sidecar");
        assert_eq!(digest, format!("{HASH}  evidence.final.json\n"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pass_tolerates_a_superseded_nonzero_status_retry() {
        // A non-zero status retry journaled before the accepted sample of
        // the same sampling operation does not block a pass.
        let mut evidence = passing();
        let retry = CliCommandRecord {
            step: super::STATUS_COMMAND_STEP.to_owned(),
            exit_code: Some(1),
            wall_ms: 1,
            stdout: String::new(),
            stderr: "pipeline down".to_owned(),
        };
        evidence.commands.insert(2, retry);
        evidence.counters.cli_commands = 7;
        let args = probe_args();
        assert!(evidence.validate_bound(&binding(&args)).is_ok());

        // The accepted sample itself is still gated: a non-zero last record
        // of a status run blocks a pass.
        let mut gated = passing();
        gated.commands[3].exit_code = Some(1);
        assert!(gated
            .validate()
            .expect_err("accepted status sample must be exit 0")
            .message()
            .contains("accepted status sample"),);
    }

    #[test]
    fn publish_distinguishes_stale_pending_from_failed_evidence() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        fs::write(store.pending_path(), b"not json").expect("torn pending");
        let args = probe_args();
        let binding = binding(&args);
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("torn pending must fail");
        assert!(
            error.message().contains("stale or unreadable"),
            "{}",
            error.message()
        );
        assert!(!store.final_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fail_stays_pending_and_cannot_be_published() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&failing()).expect("pending");
        let args = probe_args();
        let binding = binding(&args);
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("failed evidence must fail");
        assert!(
            error
                .message()
                .contains("refusing to publish failed evidence"),
            "{}",
            error.message()
        );
        assert!(store.pending_path().exists());
        assert!(!store.final_path().exists());
        let text = fs::read_to_string(store.pending_path()).expect("read");
        assert!(text.is_ascii());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dry_run_evidence_never_validates_or_publishes_as_final() {
        let mut rehearsal = passing();
        rehearsal.mode = RunMode::DryRun;
        // The pass shape holds structurally (a rehearsal must satisfy every
        // structural rule to be publishable at all), but the run binding
        // refuses to treat it as a live run.
        rehearsal
            .validate()
            .expect("rehearsal keeps the pass shape");
        let args = probe_args();
        let binding = binding(&args);
        assert!(
            rehearsal
                .validate_bound(&binding)
                .expect_err("mode")
                .message()
                .contains("evidence mode does not match the run"),
            "a dry-run document must never bind as a live run"
        );
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&rehearsal).expect("pending");
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("rehearsal must never publish as final");
        assert!(
            error.message().contains("dry-run evidence as final"),
            "{}",
            error.message()
        );
        assert!(store.pending_path().exists());
        assert!(!store.final_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dryrun_publish_round_trip_writes_a_distinct_artifact() {
        let mut rehearsal = passing();
        rehearsal.mode = RunMode::DryRun;
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&rehearsal).expect("pending");
        let args = probe_args();
        let mut dryrun = binding(&args);
        dryrun.mode = RunMode::DryRun;
        let published = store
            .publish_dryrun(&dryrun, &FixedHasher(HASH))
            .expect("publish rehearsal");
        assert_eq!(
            published.file_name().expect("name").to_string_lossy(),
            EVIDENCE_DRYRUN_FILE
        );
        assert!(published.exists());
        assert!(!store.pending_path().exists());
        assert!(!store.final_path().exists());
        let digest =
            fs::read_to_string(store.staging.join(EVIDENCE_DRYRUN_DIGEST_FILE)).expect("sidecar");
        assert!(digest.trim_end().ends_with(EVIDENCE_DRYRUN_FILE));
        let bytes = fs::read(&published).expect("read");
        let raw: serde_json::Value = serde_json::from_slice(&bytes).expect("json value");
        assert_eq!(
            raw["mode"], "dry-run",
            "the serialized mode must use the documented spelling"
        );
        let reparsed: Evidence = serde_json::from_slice(&bytes).expect("parse");
        assert_eq!(reparsed.mode, RunMode::DryRun);
        reparsed
            .validate_bound(&dryrun)
            .expect("rehearsal stays bound");
        let live = binding(&args);
        assert!(
            reparsed.validate_bound(&live).is_err(),
            "a rehearsal must never bind as a live run"
        );
        let _ = fs::remove_dir_all(&root);

        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&passing()).expect("pending");
        let args = probe_args();
        let mut dryrun = binding(&args);
        dryrun.mode = RunMode::DryRun;
        let error = store
            .publish_dryrun(&dryrun, &FixedHasher(HASH))
            .expect_err("live evidence must never publish as dry-run");
        assert!(
            error
                .message()
                .contains("live evidence as a dry-run artifact"),
            "{}",
            error.message()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn publish_never_overwrites_final() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&passing()).expect("pending");
        let args = probe_args();
        let binding = binding(&args);
        store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect("publish");
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("second publish must fail");
        assert!(error.message().contains("refusing to overwrite"));
        let _ = fs::remove_dir_all(&root);

        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&passing()).expect("pending");
        fs::write(store.staging.join(EVIDENCE_FINAL_DIGEST_FILE), b"stale").expect("stale digest");
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("a stale digest must block publication before the rename");
        assert!(error.message().contains("existing evidence digest"));
        assert!(!store.final_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn publish_refuses_foreign_pending() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-9", NONCE, &PlainStaging).expect("store");
        store.write_pending(&passing()).expect("pending");
        let args = probe_args();
        let binding = binding(&args);
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("foreign pending must fail");
        assert!(error.message().contains("does not belong"));
        assert!(store.pending_path().exists());
        assert!(!store.final_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn publish_refuses_binding_mismatch() {
        let root = temp_root();
        let store = EvidenceStore::open(&root, "window-1", NONCE, &PlainStaging).expect("store");
        store.write_pending(&passing()).expect("pending");
        let args = probe_args();
        let mut binding = binding(&args);
        binding.commit = "ffffffffffffffffffffffffffffffffffffffff";
        let error = store
            .publish_pass(&binding, &FixedHasher(HASH))
            .expect_err("commit mismatch must fail");
        assert!(error.message().contains("commit"));
        assert!(store.pending_path().exists());
        assert!(!store.final_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pass_requires_attached_status_before_and_after() {
        let mut evidence = passing();
        evidence.status_after = None;
        assert!(evidence
            .validate()
            .expect_err("missing after-probe status")
            .message()
            .contains("status samples before and after"));

        let mut evidence = passing();
        evidence.status_before.as_mut().expect("before").pipeline = "control_only".to_owned();
        assert!(evidence
            .validate()
            .expect_err("detached status")
            .message()
            .contains("attached pipeline"));

        let mut fatal = passing();
        fatal.status_before.as_mut().expect("before").fatal = true;
        assert!(fatal
            .validate()
            .expect_err("a fatal sample cannot be a passing window")
            .message()
            .contains("fatal"));
    }

    #[test]
    fn pass_requires_a_nonzero_pipeline_counter_delta() {
        let mut evidence = passing();
        evidence.status_after = Some(passing_snapshot());
        assert!(evidence
            .validate()
            .expect_err("no counter movement")
            .message()
            .contains("did not advance"));

        // Either named counter alone is enough; the gate uses their sum.
        // Both cases start from the before-probe sample so only one counter
        // advances.
        let mut packets_only = passing();
        packets_only.status_after = Some(passing_snapshot());
        packets_only
            .status_after
            .as_mut()
            .expect("after")
            .counters
            .insert("pipeline.packets".to_owned(), 12);
        assert!(packets_only.validate().is_ok());

        let mut direct_only = passing();
        direct_only.status_after = Some(passing_snapshot());
        direct_only
            .status_after
            .as_mut()
            .expect("after")
            .counters
            .insert("pipeline.direct".to_owned(), 10);
        assert!(direct_only.validate().is_ok());

        // A counter that moved backwards cannot fabricate a delta.
        let mut backwards = passing();
        let after = backwards.status_after.as_mut().expect("after");
        after.counters.insert("pipeline.packets".to_owned(), 10);
        after.counters.insert("pipeline.direct".to_owned(), 9);
        assert!(backwards.validate().is_err());
    }

    #[test]
    fn pass_compares_the_journaled_service_start_type_and_image_path() {
        use crate::state::ServiceStartType;

        let mut evidence = passing();
        evidence.transitions[4].start_type = Some(ServiceStartType::Manual);
        assert!(evidence
            .validate()
            .expect_err("start type changed")
            .message()
            .contains("service config changed"));

        let mut evidence = passing();
        // The whole journal moves to the foreign driver except the restored
        // step, so only the baseline/restore comparison can fail.
        evidence.transitions[0].start_type = Some(ServiceStartType::Manual);
        evidence.transitions[1].start_type = Some(ServiceStartType::Manual);
        evidence.transitions[4].start_type = Some(ServiceStartType::Manual);
        evidence.transitions[4].image_path = Some("C:\\drivers\\foreign.sys".to_owned());
        assert!(evidence
            .validate()
            .expect_err("image path changed")
            .message()
            .contains("service config changed"));

        evidence.transitions[0].image_path = evidence.transitions[4].image_path.clone();
        evidence.transitions[1].image_path = evidence.transitions[4].image_path.clone();
        let restore = evidence.restore.as_mut().expect("restore");
        restore.before.start_type = ServiceStartType::Manual;
        restore.after.start_type = ServiceStartType::Manual;
        restore.after.image_path = evidence.transitions[4].image_path.clone();
        restore.before.image_path = restore.after.image_path.clone();
        assert!(evidence.validate().is_ok());

        // A raw value change alone must fail even when the mapped enum
        // agrees: two unknown start types never match each other blindly.
        let mut evidence = passing();
        evidence.transitions[0].raw_start_type = Some(7);
        evidence.transitions[1].raw_start_type = Some(7);
        evidence.transitions[4].raw_start_type = Some(7);
        evidence.transitions[0].start_type = Some(ServiceStartType::Unknown);
        evidence.transitions[1].start_type = Some(ServiceStartType::Unknown);
        evidence.transitions[4].start_type = Some(ServiceStartType::Unknown);
        let restore = evidence.restore.as_mut().expect("restore");
        restore.before.raw_start_type = Some(7);
        restore.after.raw_start_type = Some(9);
        restore.before.start_type = ServiceStartType::Unknown;
        restore.after.start_type = ServiceStartType::Unknown;
        assert!(evidence
            .validate()
            .expect_err("raw start type changed")
            .message()
            .contains("restore left the service"));
    }

    #[test]
    fn status_records_may_repeat_anywhere_in_the_journal() {
        let mut evidence = passing();
        evidence
            .commands
            .insert(0, record(super::STATUS_COMMAND_STEP));
        evidence.commands.push(record(super::STATUS_COMMAND_STEP));
        evidence.counters.cli_commands = 8;
        let args = probe_args();
        assert!(evidence.validate_bound(&binding(&args)).is_ok());
    }

    #[test]
    fn staging_directory_is_exclusive() {
        let root = temp_root();
        let _store = EvidenceStore::open(&root, "window-3", NONCE, &PlainStaging).expect("store");
        EvidenceStore::open(&root, "window-3", NONCE, &PlainStaging).expect_err("duplicate");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_name_rejects_separators() {
        assert!(super::validate_staging_name("a/b").is_err());
        assert!(super::validate_staging_name("..").is_err());
        assert!(super::validate_staging_name("safe-name_1").is_ok());
    }

    #[test]
    fn pass_requires_the_post_cleanup_residue_observation() {
        let mut evidence = passing();
        evidence.cleanup = None;
        assert!(evidence
            .validate()
            .expect_err("missing cleanup")
            .message()
            .contains("post-cleanup residue observation"));

        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: false,
            data_root_exists: false,
            adpi_state: super::WindivertState::Absent,
            preserved_files: Vec::new(),
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        });
        assert!(evidence
            .validate()
            .expect_err("residue")
            .message()
            .contains("residue remains"));
    }

    #[test]
    fn pass_accepts_residue_that_every_preserved_entry_explains() {
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned(), "payload\\NOTICE".to_owned()],
            install_entries: vec![
                "foreign.dll".to_owned(),
                "payload\\NOTICE".to_owned(),
                "payload".to_owned(),
            ],
            data_entries: vec!["install.json".to_owned(), "windivert.json".to_owned()],
        });
        assert!(evidence.validate().is_ok());
    }

    #[test]
    fn product_owned_install_names_cannot_be_preserved() {
        for name in [
            "adpi-service.exe",
            "service.toml",
            "domains.toml",
            "strategies.toml",
            "owner.sid",
            "install.json",
            "windivert.json",
            "WinDivert.dll",
            "WinDivert64.sys",
            "LICENSE",
            "WinDivert-NOTICE.txt",
            "WinDivert-SOURCE-OFFER.txt",
        ] {
            // Case must not smuggle a product-owned top-level name through.
            for spelling in [name.to_owned(), name.to_uppercase()] {
                let mut evidence = passing();
                evidence.cleanup = Some(super::CleanupObservation {
                    record_present: true,
                    install_root_exists: true,
                    data_root_exists: true,
                    adpi_state: super::WindivertState::Absent,
                    preserved_files: vec![spelling.clone()],
                    install_entries: vec![spelling.clone()],
                    data_entries: vec!["install.json".to_owned()],
                });
                let error = evidence.validate().expect_err("product-owned residue");
                assert!(
                    error.message().contains("product-owned install-root name"),
                    "{spelling}: {error:?}"
                );
            }
        }
    }

    #[test]
    fn product_owned_names_are_rejected_in_any_path_component() {
        // The install root is flat, but residue is a path: a nested spelling
        // must not smuggle a product file through as "foreign" residue.
        for name in [
            "sub\\adpi-service.exe",
            "payload/WinDivert64.sys",
            "payload\\WINDIVERT.DLL",
            "deep/nested/dir/install.json",
            "payload/WinDivert-NOTICE.TXT",
        ] {
            let mut evidence = passing();
            evidence.cleanup = Some(super::CleanupObservation {
                record_present: true,
                install_root_exists: true,
                data_root_exists: true,
                adpi_state: super::WindivertState::Absent,
                preserved_files: vec![name.to_owned()],
                install_entries: vec![name.to_owned()],
                data_entries: vec!["install.json".to_owned()],
            });
            let error = evidence
                .validate()
                .expect_err(&format!("nested product-owned residue: {name}"));
            assert!(
                error.message().contains("product-owned install-root name"),
                "{name}: {error:?}"
            );
        }
    }

    #[test]
    fn a_preserved_directory_explains_its_observed_subtree() {
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["payload".to_owned()],
            install_entries: vec!["payload/NOTICE".to_owned(), "payload/lib.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        });
        assert!(evidence.validate().is_ok(), "{:?}", evidence.validate());
    }

    #[test]
    fn a_pass_cannot_claim_an_absent_observed_config_version() {
        let mut evidence = passing();
        evidence.config_version = None;
        assert!(evidence
            .validate()
            .expect_err("config version must be observed")
            .message()
            .contains("config version"));
    }

    #[test]
    fn pass_rejects_residue_a_preserved_entry_cannot_explain() {
        // The install record alone with one relative preserved entry: no
        // observed remaining root can host that entry, so the residue is
        // unexplained.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: false,
            data_root_exists: false,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned()],
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        });
        assert!(evidence
            .validate()
            .expect_err("unexplained record")
            .message()
            .contains("relative to the install root"));

        // A preserved entry without the record the CLI keeps for it.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: false,
            install_root_exists: true,
            data_root_exists: false,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned()],
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        });
        assert!(evidence
            .validate()
            .expect_err("missing record")
            .message()
            .contains("no install record was observed"));

        // Absolute, drive-qualified and traversal entries are not paths under
        // a remaining product root.
        for name in [
            "C:\\payload\\foreign.dll",
            "\\payload\\foreign.dll",
            "/payload/foreign.dll",
            "payload/../foreign.dll",
            "payload//foreign.dll",
        ] {
            let mut evidence = passing();
            evidence.cleanup = Some(super::CleanupObservation {
                record_present: true,
                install_root_exists: true,
                data_root_exists: true,
                adpi_state: super::WindivertState::Absent,
                preserved_files: vec![name.to_owned()],
                install_entries: Vec::new(),
                data_entries: Vec::new(),
            });
            assert!(
                evidence.validate().is_err(),
                "entry '{name}' must not explain residue"
            );
        }

        // Repetition and an unbounded list are rejected as well.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned(), "FOREIGN.DLL".to_owned()],
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        });
        assert!(evidence
            .validate()
            .expect_err("duplicate entry")
            .message()
            .contains("repeats"));

        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: (0..=super::MAX_CLEANUP_PRESERVED_FILES)
                .map(|index| format!("file-{index}.dll"))
                .collect(),
            install_entries: Vec::new(),
            data_entries: Vec::new(),
        });
        assert!(evidence
            .validate()
            .expect_err("too many entries")
            .message()
            .contains("are accepted"));
    }

    #[test]
    fn pass_reconciles_preserved_files_with_observed_residue() {
        // Exact subset passes: the install set equals the preserved set and
        // the data set is exactly the known artifacts.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned()],
            install_entries: vec!["foreign.dll".to_owned()],
            data_entries: vec!["install.json".to_owned(), "windivert.json".to_owned()],
        });
        assert!(evidence.validate().is_ok());

        // An extra residual file under the install root fails: the observed
        // set is no longer a subset of the preserved set.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned()],
            install_entries: vec!["foreign.dll".to_owned(), "extra.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        });
        assert!(evidence
            .validate()
            .expect_err("extra residue")
            .message()
            .contains("not in preserved_files"));

        // A preserved entry missing from disk fails: every preserved entry
        // must be observed.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned(), "other.dll".to_owned()],
            install_entries: vec!["foreign.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        });
        assert!(evidence
            .validate()
            .expect_err("missing preserved")
            .message()
            .contains("was not observed"));

        // An unknown data-root entry fails even when the install set matches.
        let mut evidence = passing();
        evidence.cleanup = Some(super::CleanupObservation {
            record_present: true,
            install_root_exists: true,
            data_root_exists: true,
            adpi_state: super::WindivertState::Absent,
            preserved_files: vec!["foreign.dll".to_owned()],
            install_entries: vec!["foreign.dll".to_owned()],
            data_entries: vec!["install.json".to_owned(), "extra.log".to_owned()],
        });
        assert!(evidence
            .validate()
            .expect_err("data residue")
            .message()
            .contains("not a known data-root artifact"));
    }

    #[test]
    fn preserved_entries_reject_trailing_dot_space_and_device_names() {
        for name in [
            "payload/WinDivert64.sys.",
            "payload/WinDivert64.sys ",
            "payload./WinDivert64.sys",
            "payload /WinDivert64.sys",
            "CON",
            "con.txt",
            "PRN.log",
            "AUX",
            "NUL",
            "COM1",
            "com9.sys",
            "LPT1",
            "lpt9.log",
            "payload/COM1",
            "payload/nul.txt",
        ] {
            let mut evidence = passing();
            evidence.cleanup = Some(super::CleanupObservation {
                record_present: true,
                install_root_exists: true,
                data_root_exists: true,
                adpi_state: super::WindivertState::Absent,
                preserved_files: vec![name.to_owned()],
                install_entries: vec![name.to_owned()],
                data_entries: vec!["install.json".to_owned()],
            });
            assert!(
                evidence.validate().is_err(),
                "entry '{name}' must be rejected"
            );
        }
    }

    #[test]
    fn pass_rejects_a_registered_adaptive_dpi_service_after_cleanup() {
        for state in [
            super::WindivertState::Running,
            super::WindivertState::NotRunning,
        ] {
            let mut evidence = passing();
            evidence.cleanup = Some(super::CleanupObservation {
                record_present: false,
                install_root_exists: false,
                data_root_exists: false,
                adpi_state: state,
                preserved_files: Vec::new(),
                install_entries: Vec::new(),
                data_entries: Vec::new(),
            });
            assert!(evidence
                .validate()
                .expect_err("service left registered")
                .message()
                .contains("expected absent"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn protected_staging_uses_the_task15_policy_and_requires_an_elevated_owner() {
        use super::ProtectedStaging;
        use crate::orchestrator::ElevationCheck;
        // O:BA with BU:FR only: the operator account has no write ACE.
        assert_eq!(
            adpi_win::installer_windows::STAGING_ROOT_SDDL,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)"
        );
        let root = temp_root();
        let elevated = crate::elevation::TokenElevation
            .is_elevated()
            .expect("elevation probe");
        if elevated {
            let store = EvidenceStore::open(&root, "window-4", NONCE, &ProtectedStaging)
                .expect("protected store");
            assert!(store.staging_dir().is_dir());
            EvidenceStore::open(&root, "window-4", NONCE, &ProtectedStaging)
                .expect_err("duplicate");
        } else {
            // A non-elevated shell cannot set the Administrators owner; the
            // protected factory must fail closed instead of falling back to
            // an operator-owned directory.
            let error = EvidenceStore::open(&root, "window-4", NONCE, &ProtectedStaging)
                .expect_err("non-elevated protected staging");
            assert!(
                error
                    .message()
                    .contains("cannot create protected output directory"),
                "{}",
                error.message()
            );
        }
        let _ = fs::remove_dir_all(&root);
    }
}
