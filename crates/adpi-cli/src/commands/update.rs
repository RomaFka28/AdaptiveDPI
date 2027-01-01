//! Local adpi update workflow: check, verify and apply a GitHub release.
//!
//! The CLI drives the updater because the running service cannot replace its
//! own executable. Network access and signature verification are injected by
//! [`WinHttpReleaseTransport`] and [`P256AttestationTrust`].
//!
//! The production release public key is a source constant pinned by the
//! owner: [`P256AttestationTrust::production`] builds the trust anchor from it
//! and fails closed while [`PINNED_RELEASE_PUBLIC_KEY`] is None, so no update
//! can be activated with a test key or a key supplied through the environment,
//! the command line or a configuration file.
//!
//! The install root comes from ADPI_INSTALL_ROOT and drives both the installer
//! and the staging directory. Staging defaults to a subdirectory of that
//! protected root instead of a fixed user-writable temporary directory, and an
//! explicit ADPI_STAGING_DIR must name exactly `.update-staging` inside that
//! root: uninstall knows only that fixed directory, so any other name would
//! survive a removal as unowned garbage.
//!
//! The consumed release is the final Task 16 contract: flat assets
//! `adpi-cli.exe`, `adpi-service.exe`, `service.toml`, `domains.toml` and
//! `strategies.toml`, with both binaries packaged from cargo
//! `compiler-artifact` output by `scripts/release.ps1`. This module only
//! downloads, verifies and installs those assets; it never repackages them.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use adpi_service::update::{
    apply_update, verify_staged_attempt, AttestationStatement, AttestationTrust, HttpRequest,
    HttpResponse, InstallRoot, ReleaseClient, ReleaseTransport, ReleaseVersion, RollbackOutcome,
    SelfTestProbe, ServiceUpdateHost, UpdateError, UpdatePlan, UpdateReport, UpdateStatus,
};
use adpi_service::ServiceControl;

#[cfg(windows)]
pub(crate) mod production;

use crate::{CliCommand, CliError, ExitCode};

/// Environment variable with the installation directory.
pub const INSTALL_ROOT_ENV: &str = "ADPI_INSTALL_ROOT";
/// Environment variable with the staging directory.
pub const STAGING_DIR_ENV: &str = "ADPI_STAGING_DIR";
/// Default staging directory inside the install root.
pub const DEFAULT_STAGING_DIR_NAME: &str = adpi_config::UPDATE_STAGING_DIR;
/// Release public key pinned into the production binary.
///
/// This is a source constant, never a command-line, environment or config
/// value. While it is None the production trust anchor refuses every release,
/// so updates cannot be activated with a test key.
pub const PINNED_RELEASE_PUBLIC_KEY: Option<&str> =
    Some("0470b6654df8e738cfa92b11e87b1b6a271e3bcf502fe3a35ba4205abf934b1f9f92c45b07774ddae140a3fbfe862da1d8be1ee686db3022974a87d057661c660c");
/// Exact length of an uncompressed SEC1 P-256 point in hexadecimal.
const P256_PUBLIC_KEY_HEX_LEN: usize = 130;

/// Attestation trust backed by the pinned ECDSA P-256 release key.
///
/// The wrapper validates the key shape once at construction and delegates the
/// signature check to the Windows CNG verifier in adpi-win. It never falls back
/// to an accepting verifier: a failed check becomes
/// [`UpdateError::AttestationSignatureRejected`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P256AttestationTrust {
    public_key_hex: String,
}

impl P256AttestationTrust {
    /// Builds the production trust anchor from [`PINNED_RELEASE_PUBLIC_KEY`].
    ///
    /// Fails closed while no release key is pinned: this is the build-time
    /// gate that keeps the update path inactive.
    pub fn production() -> Result<Self, UpdateError> {
        match PINNED_RELEASE_PUBLIC_KEY {
            Some(key) => Self::from_public_key(key),
            None => Err(UpdateError::AttestationSignatureRejected {
                reason: "no release public key is pinned in this build".to_owned(),
            }),
        }
    }

    fn from_public_key(public_key_hex: &str) -> Result<Self, UpdateError> {
        let valid = public_key_hex.len() == P256_PUBLIC_KEY_HEX_LEN
            && public_key_hex.starts_with("04")
            && public_key_hex.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !valid {
            return Err(UpdateError::AttestationSignatureRejected {
                reason: "pinned release public key is not an uncompressed P-256 point".to_owned(),
            });
        }
        Ok(Self {
            public_key_hex: public_key_hex.to_ascii_lowercase(),
        })
    }

    /// Test-only constructor for a known-answer key.
    ///
    /// Compiled out of production builds so no caller can substitute a key.
    #[cfg(test)]
    fn with_public_key(public_key_hex: &str) -> Self {
        Self::from_public_key(public_key_hex).expect("test public key")
    }
}

impl AttestationTrust for P256AttestationTrust {
    fn verify(&self, statement: &AttestationStatement, signature: &str) -> Result<(), UpdateError> {
        adpi_win::update_support::verify_p256_sha256_hex(
            &statement.canonical_bytes(),
            signature,
            &self.public_key_hex,
        )
        .map_err(|error| UpdateError::AttestationSignatureRejected {
            reason: error.to_string(),
        })
    }
}

/// Environment variable with an optional GitHub token for private releases.
///
/// The token only authorizes the download; it never participates in the
/// signature trust anchor, which stays the pinned source constant.
pub const UPDATE_TOKEN_ENV: &str = "ADPI_UPDATE_TOKEN";

/// Release transport backed by bounded, redirect-free WinHTTP.
///
/// Every request URL is validated by the portable release-transport validator
/// before the Windows transport is entered, so a foreign or malformed URL is
/// refused without creating a socket. An optional bearer token is sent only to
/// api.github.com, which keeps a private repository's releases readable.
#[derive(Clone, Default)]
pub struct WinHttpReleaseTransport {
    token: Option<String>,
}

/// Debug output never prints the bearer token: a stray log line or panic
/// payload would otherwise leak it into the service log.
impl std::fmt::Debug for WinHttpReleaseTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinHttpReleaseTransport")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl WinHttpReleaseTransport {
    /// Creates the production transport without a token.
    #[must_use]
    pub const fn new() -> Self {
        Self { token: None }
    }

    /// Creates the production transport with a token for a private repository.
    #[must_use]
    fn with_token(token: Option<String>) -> Self {
        Self { token }
    }
}

/// Sanitizes the optional update token from the environment.
///
/// An empty or whitespace-only value is treated as absent; the transport
/// rejects control characters or non-ASCII before any request.
#[must_use]
pub fn sanitize_update_token(raw: Option<OsString>) -> Option<String> {
    raw.and_then(|value| value.into_string().ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

impl ReleaseTransport for WinHttpReleaseTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
        adpi_service::update::validate_release_transport_url(&request.url).map_err(|reason| {
            UpdateError::Transport(format!("release URL was refused: {reason}"))
        })?;
        let accept = match request.accept {
            adpi_service::update::Accept::Json => None,
            adpi_service::update::Accept::OctetStream => Some("application/octet-stream"),
        };
        let response = adpi_win::update_support::https_get_with_bearer(
            &request.url,
            self.token.as_deref(),
            accept,
        )
        .map_err(|error| UpdateError::Transport(error.to_string()))?;
        Ok(HttpResponse {
            status: response.status,
            body: response.body,
        })
    }
}

/// Parameters of one local update run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOptions {
    /// Only check the release; do not stage or install it.
    pub check: bool,
    /// Directory with the installed AdaptiveDPI files.
    pub install_root: PathBuf,
    /// Staging directory inside the install root.
    pub staging_dir: PathBuf,
    /// Installer data root, used when the install root has no update state.
    ///
    /// `adpi install` records the product version in
    /// `%ProgramData%\AdaptiveDPI\install.json`; the updater only reads it
    /// as a fallback, never as a trust root.
    pub data_root: Option<PathBuf>,
}

impl UpdateOptions {
    /// Builds options from the parsed command and an environment lookup.
    ///
    /// The install root has no implicit default: an update must never guess at
    /// a real installation. Staging defaults to a subdirectory of that root.
    pub fn from_command<Env>(command: &CliCommand, env: Env) -> Result<Self, CliError>
    where
        Env: Fn(&str) -> Option<OsString>,
    {
        let check = match command {
            CliCommand::Update { check } => *check,
            CliCommand::UpdateRecover | CliCommand::UpdateApplyStaged(_) => false,
            _ => {
                return Err(CliError::Usage(
                    "update options require the update command".to_owned(),
                ))
            }
        };
        let install_root = env(INSTALL_ROOT_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                CliError::Usage(format!(
                    "{INSTALL_ROOT_ENV} must point at the AdaptiveDPI install directory"
                ))
            })?;
        let staging_dir = env(STAGING_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| install_root.join(DEFAULT_STAGING_DIR_NAME));
        let data_root = env("ProgramData")
            .filter(|value| !value.is_empty())
            .map(|value| PathBuf::from(value).join(adpi_win::installer::PRODUCT_NAME));
        Ok(Self {
            check,
            install_root,
            staging_dir,
            data_root,
        })
    }
}

/// Result of a local update run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOutcome {
    /// Only the release was checked.
    pub check_only: bool,
    /// Release version offered by GitHub.
    pub available: ReleaseVersion,
    /// Update report; absent when only checking.
    pub report: Option<UpdateReport>,
}

impl UpdateOutcome {
    /// Exit code for the CLI.
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self.report {
            None => ExitCode::Ok,
            Some(UpdateReport {
                status: UpdateStatus::Installed | UpdateStatus::UpToDate,
                ..
            }) => ExitCode::Ok,
            Some(_) => ExitCode::Runtime,
        }
    }

    /// JSON document printed for the json output mode.
    #[must_use]
    pub fn to_json(&self) -> String {
        let report = self
            .report
            .as_ref()
            .and_then(|report| serde_json::to_value(report).ok())
            .unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "check_only": self.check_only,
            "available": self.available.to_string(),
            "update": report,
        })
        .to_string()
    }

    /// Parses a JSON document emitted by [`Self::to_json`].
    pub fn from_json(text: &str) -> Result<Self, UpdateError> {
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| UpdateError::Parse(format!("invalid update outcome JSON: {error}")))?;
        let check_only = value
            .get("check_only")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| {
                UpdateError::Parse("update outcome JSON is missing boolean check_only".to_owned())
            })?;
        let available_text = value
            .get("available")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                UpdateError::Parse("update outcome JSON is missing string available".to_owned())
            })?;
        let available = ReleaseVersion::parse(available_text)?;
        let report = match value.get("update") {
            None | Some(serde_json::Value::Null) => None,
            Some(report_value) => {
                let parsed: UpdateReport =
                    serde_json::from_value(report_value.clone()).map_err(|error| {
                        UpdateError::Parse(format!("invalid update report JSON: {error}"))
                    })?;
                Some(parsed)
            }
        };
        Ok(Self {
            check_only,
            available,
            report,
        })
    }

    /// Human-readable one-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let Some(report) = &self.report else {
            return format!(
                "release {} is available; --check did not install anything",
                self.available
            );
        };
        match report.status {
            UpdateStatus::UpToDate => format!("{} is already up to date", report.installed_version),
            UpdateStatus::Installed => format!(
                "installed {} (previous {})",
                report.installed_version, report.previous_version
            ),
            UpdateStatus::RolledBack => format!(
                "update failed and was rolled back to {}",
                report.installed_version
            ),
            UpdateStatus::RollbackFailed => format!(
                "update failed and the rollback did not complete; check {}",
                report.installed_version
            ),
        }
    }
}

/// Runs one check or update against an injected transport, trust and service.
///
/// The installer and the installed version both come from
/// options.install_root, so idempotence and the staging prefix guard apply to
/// the real installation rather than to a caller-supplied version. Verified
/// digests travel from the in-process StagedRelease into the plan; the staged
/// directory on disk is never the trust root.
pub fn run_update<Transport, Control, Probe>(
    options: &UpdateOptions,
    transport: Transport,
    trust: &dyn AttestationTrust,
    control: Control,
    probe: Probe,
) -> Result<UpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
    Control: ServiceControl,
    Probe: SelfTestProbe,
{
    if !staging_is_inside(&options.install_root, &options.staging_dir) {
        return Err(UpdateError::Host(
            "staging directory must be the .update-staging directory of the install root"
                .to_owned(),
        ));
    }

    let mut installer = InstallRoot::new(&options.install_root);
    if let Some(data_root) = &options.data_root {
        installer = installer.with_data_root(data_root);
    }
    // A pending rollback backup means the record may name the target while
    // the root mixes both versions; never answer "up to date" for it.
    installer.ensure_no_pending_rollback()?;
    let installed = installer
        .effective_installed_version()?
        .ok_or(UpdateError::InstalledVersionUnknown)?;

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable()?;
    // The attestation is checked before any branch reports a version: a
    // check-only run or an up-to-date result never reaches stage(), so an
    // unsigned or wrongly signed manifest must fail here instead of being
    // reported as trusted.
    metadata.verify_attestation(trust)?;

    if options.check {
        let is_current = metadata.version <= installed;
        if is_current {
            probe.self_test(&installed).map_err(|error| {
                UpdateError::Host(format!(
                    "cannot confirm recorded version {installed} on the running service: {error}"
                ))
            })?;
        }
        // The network request and probe can take time. Revalidate local
        // observations before reporting a check result without a lock.
        installer.ensure_no_pending_rollback()?;
        if installer.effective_installed_version()? != Some(installed) {
            return Err(UpdateError::Host(
                "the installed version changed during the release check; repeat the check"
                    .to_owned(),
            ));
        }
        // A check must never install or repair, and an older release is not
        // "available": report the installed version as up to date instead of
        // advertising a downgrade.
        if is_current {
            return Ok(UpdateOutcome {
                check_only: true,
                available: installed,
                report: Some(UpdateReport {
                    status: UpdateStatus::UpToDate,
                    previous_version: installed,
                    installed_version: installed,
                    rollback: RollbackOutcome::NotNeeded,
                }),
            });
        }
        return Ok(UpdateOutcome {
            check_only: true,
            available: metadata.version,
            report: None,
        });
    }

    // Build the plan before downloading anything: the downgrade check must
    // refuse an older release before its payload is staged.
    let mut host = ServiceUpdateHost::new(control, installer, probe);
    let planned = UpdatePlan::new(installed, metadata.version, options.staging_dir.clone())?;
    if planned.is_current() {
        let report = apply_update(&mut host, &planned)?;
        return Ok(UpdateOutcome {
            check_only: false,
            available: metadata.version,
            report: Some(report),
        });
    }

    let staged = client.stage(&metadata, &options.staging_dir, trust)?;
    let plan = staged.plan(installed)?;
    let report = apply_update(&mut host, &plan)?;
    Ok(UpdateOutcome {
        check_only: false,
        available: metadata.version,
        report: Some(report),
    })
}

/// Result of attempting to delegate installation to a verified staged CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffOutcome {
    /// The staged CLI handled the update and returned its outcome.
    Completed(UpdateOutcome),
    /// The staged CLI does not support `--apply-staged` (usage exit code).
    Unsupported,
}

/// Launches a verified staged `adpi-cli.exe` to apply a staged attempt.
pub trait StagedHandoff {
    /// Executes `staged_cli --json update --apply-staged <attempt_dir>`.
    fn run(
        &mut self,
        staged_cli: &Path,
        attempt_dir: &Path,
        options: &UpdateOptions,
    ) -> Result<HandoffOutcome, UpdateError>;
}

/// Runs one update with verified handoff to the staged `adpi-cli.exe`.
///
/// The parent stages assets using [`ReleaseClient::stage_for_handoff`] and
/// holds the staging attempt lock until the child finishes. If the staged CLI
/// is missing or returns [`HandoffOutcome::Unsupported`], the parent falls back
/// to in-process verification and installation. Any completed outcome —
/// including `RolledBack` or `RollbackFailed` — is returned directly without
/// retrying.
pub fn run_update_with_handoff<Transport, Control, Probe, Handoff>(
    options: &UpdateOptions,
    transport: Transport,
    trust: &dyn AttestationTrust,
    control: Control,
    probe: Probe,
    handoff: &mut Handoff,
) -> Result<UpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
    Control: ServiceControl,
    Probe: SelfTestProbe,
    Handoff: StagedHandoff,
{
    if !staging_is_inside(&options.install_root, &options.staging_dir) {
        return Err(UpdateError::Host(
            "staging directory must be the .update-staging directory of the install root"
                .to_owned(),
        ));
    }

    let mut installer = InstallRoot::new(&options.install_root);
    if let Some(data_root) = &options.data_root {
        installer = installer.with_data_root(data_root);
    }
    installer.ensure_no_pending_rollback()?;
    let installed = installer
        .effective_installed_version()?
        .ok_or(UpdateError::InstalledVersionUnknown)?;

    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable()?;
    metadata.verify_attestation(trust)?;

    if options.check {
        let is_current = metadata.version <= installed;
        if is_current {
            probe.self_test(&installed).map_err(|error| {
                UpdateError::Host(format!(
                    "cannot confirm recorded version {installed} on the running service: {error}"
                ))
            })?;
        }
        installer.ensure_no_pending_rollback()?;
        if installer.effective_installed_version()? != Some(installed) {
            return Err(UpdateError::Host(
                "the installed version changed during the release check; repeat the check"
                    .to_owned(),
            ));
        }
        if is_current {
            return Ok(UpdateOutcome {
                check_only: true,
                available: installed,
                report: Some(UpdateReport {
                    status: UpdateStatus::UpToDate,
                    previous_version: installed,
                    installed_version: installed,
                    rollback: RollbackOutcome::NotNeeded,
                }),
            });
        }
        return Ok(UpdateOutcome {
            check_only: true,
            available: metadata.version,
            report: None,
        });
    }

    let mut host = ServiceUpdateHost::new(control, installer, probe);
    let planned = UpdatePlan::new(installed, metadata.version, options.staging_dir.clone())?;
    if planned.is_current() {
        let report = apply_update(&mut host, &planned)?;
        return Ok(UpdateOutcome {
            check_only: false,
            available: metadata.version,
            report: Some(report),
        });
    }

    let staged = client.stage_for_handoff(&metadata, &options.staging_dir, trust)?;
    if let Some(staged_cli) = staged.asset_path("adpi-cli.exe") {
        match handoff.run(staged_cli, &staged.directory, options)? {
            HandoffOutcome::Completed(outcome) => return Ok(outcome),
            HandoffOutcome::Unsupported => {}
        }
    }

    verify_staged_attempt(&staged.directory, trust)?;
    let plan = staged.plan(installed)?;
    let report = apply_update(&mut host, &plan)?;
    Ok(UpdateOutcome {
        check_only: false,
        available: metadata.version,
        report: Some(report),
    })
}

/// Applies an already-staged attempt directory after re-verifying it from scratch.
///
/// The attempt directory must be a direct child of `options.staging_dir` with
/// no `.` or `..` components. Sets `with_running_image` to the installed
/// `adpi-cli.exe` so the parent process image can be safely moved aside before
/// replacement. Never delegates to another CLI process.
pub fn run_apply_staged<Control, Probe>(
    options: &UpdateOptions,
    attempt_dir: &Path,
    trust: &dyn AttestationTrust,
    control: Control,
    probe: Probe,
) -> Result<UpdateOutcome, UpdateError>
where
    Control: ServiceControl,
    Probe: SelfTestProbe,
{
    if !staging_is_inside(&options.install_root, &options.staging_dir) {
        return Err(UpdateError::Host(
            "staging directory must be the .update-staging directory of the install root"
                .to_owned(),
        ));
    }
    if !is_direct_staging_child(&options.staging_dir, attempt_dir) {
        return Err(UpdateError::Host(
            "staged attempt directory must be a direct child of the staging directory".to_owned(),
        ));
    }

    let mut installer = InstallRoot::new(&options.install_root)
        .with_running_image(options.install_root.join("adpi-cli.exe"));
    if let Some(data_root) = &options.data_root {
        installer = installer.with_data_root(data_root);
    }
    installer.ensure_no_pending_rollback()?;
    let installed = installer
        .effective_installed_version()?
        .ok_or(UpdateError::InstalledVersionUnknown)?;

    let (metadata, verified) = verify_staged_attempt(attempt_dir, trust)?;
    let plan = UpdatePlan::with_verified(
        installed,
        metadata.version,
        attempt_dir.to_path_buf(),
        verified,
    )?;
    let mut host = ServiceUpdateHost::new(control, installer, probe);
    let report = apply_update(&mut host, &plan)?;
    Ok(UpdateOutcome {
        check_only: false,
        available: metadata.version,
        report: Some(report),
    })
}

fn is_direct_staging_child(staging_dir: &Path, attempt_dir: &Path) -> bool {
    if !attempt_dir.is_absolute() || has_dot_components(attempt_dir) {
        return false;
    }
    if attempt_dir.parent() != Some(staging_dir) {
        return false;
    }
    let Some(name) = attempt_dir.file_name() else {
        return false;
    };
    let mut name_components = Path::new(name).components();
    matches!(name_components.next(), Some(Component::Normal(_))) && name_components.next().is_none()
}

/// Outcome of downloading and verifying the full-app installer (`update --setup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupUpdateOutcome {
    /// Current installation is already at or newer than the latest release.
    UpToDate {
        /// Latest stable release version.
        version: ReleaseVersion,
    },
    /// A newer installer was verified and written to disk.
    Downloaded {
        /// Downloaded release version.
        version: ReleaseVersion,
        /// Full path to the verified installer executable.
        setup_path: PathBuf,
    },
}

impl SetupUpdateOutcome {
    /// JSON representation for `--json` output mode.
    #[must_use]
    pub fn to_json(&self) -> String {
        match self {
            Self::UpToDate { version } => serde_json::json!({
                "status": "up_to_date",
                "version": version.to_string(),
            })
            .to_string(),
            Self::Downloaded {
                version,
                setup_path,
            } => serde_json::json!({
                "status": "downloaded",
                "version": version.to_string(),
                "setup_path": setup_path.display().to_string(),
            })
            .to_string(),
        }
    }

    /// Human-readable one-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::UpToDate { version } => format!("{version} is already up to date"),
            Self::Downloaded {
                version,
                setup_path,
            } => format!(
                "downloaded verified AdaptiveDPI-Setup v{version} to {}",
                setup_path.display()
            ),
        }
    }
}

/// Checks `setup-release.json`, verifies its P-256 signature fail-closed, and
/// downloads `AdaptiveDPI-Setup.exe` when the release is newer than `current_version`.
#[cfg(test)]
pub fn run_setup_update<Transport>(
    current_version: &ReleaseVersion,
    transport: Transport,
    trust: &dyn AttestationTrust,
    dest_dir: &Path,
) -> Result<SetupUpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
{
    run_setup_update_for_versions(current_version, current_version, transport, trust, dest_dir)
}

/// Checks `setup-release.json`, verifies its P-256 signature fail-closed, and
/// prevents downgrades below `max(version_a, version_b)`.
///
/// Downloading the setup matching `max` is permitted only when `min < max`
/// so a lagging component can be aligned without allowing a downgrade.
pub fn run_setup_update_for_versions<Transport>(
    version_a: &ReleaseVersion,
    version_b: &ReleaseVersion,
    transport: Transport,
    trust: &dyn AttestationTrust,
    dest_dir: &Path,
) -> Result<SetupUpdateOutcome, UpdateError>
where
    Transport: ReleaseTransport,
{
    let (min_version, max_version) = if version_a <= version_b {
        (version_a, version_b)
    } else {
        (version_b, version_a)
    };
    let mut client = ReleaseClient::new(transport);
    let metadata = client.latest_stable_setup()?;
    // Fail closed on attestation signature before reporting up-to-date or downloading.
    metadata.verify_attestation(trust)?;
    let should_download = metadata.version > *max_version
        || (metadata.version == *max_version && min_version < max_version);
    if !should_download {
        return Ok(SetupUpdateOutcome::UpToDate {
            version: *max_version,
        });
    }
    let setup_path = client.download_verified_setup(&metadata, trust, dest_dir)?;
    Ok(SetupUpdateOutcome::Downloaded {
        version: metadata.version,
        setup_path,
    })
}

/// Returns true when the staging directory is the one the installer knows.
///
/// The check is lexical on purpose: it rejects relative roots and any path that
/// still contains "." or ".." components, and it only accepts the fixed
/// staging name inside the install root. An arbitrary subdirectory would leave
/// a directory that uninstall cannot recognise after an interrupted update, so
/// an override inside the root is rejected instead of silently becoming
/// permanent garbage.
fn staging_is_inside(root: &Path, staging: &Path) -> bool {
    if !root.is_absolute() || !staging.is_absolute() || staging == root {
        return false;
    }
    if has_dot_components(root) || has_dot_components(staging) {
        return false;
    }
    staging == root.join(DEFAULT_STAGING_DIR_NAME)
}

fn has_dot_components(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

/// Task 16 dry run: test-only signing, a local mock transport and the
/// verifier accept/reject matrix. Compiled only into unit tests.
#[cfg(test)]
mod dryrun;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use adpi_service::update::{
        sha256, AttestationStatement, AttestationSubject, AttestationTrust, FailClosedTrust,
        HttpRequest, HttpResponse, ReleaseChannel, SelfTestProbe, Sha256Digest, UpdateError,
        LATEST_STABLE_RELEASE_URL, UPDATE_BACKUP_DIR, UPDATE_LOCK_FILE,
    };
    use adpi_service::FakeControl;
    use serde_json::json;

    use super::*;

    const VERSION: &str = "0.2.0";
    const EXE: &[u8] = b"exe";

    #[test]
    fn check_only_summary_does_not_claim_an_install() {
        let outcome = UpdateOutcome {
            check_only: true,
            available: ReleaseVersion::new(0, 2, 0),
            report: None,
        };

        let summary = outcome.summary();

        assert!(summary.contains("release 0.2.0 is available"), "{summary}");
        assert!(summary.contains("--check"), "{summary}");
        assert!(summary.contains("did not install"), "{summary}");
        assert_eq!(outcome.exit_code(), ExitCode::Ok);
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("adpi-cli-update-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn manifest_url() -> String {
        format!(
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/release.json"
        )
    }

    fn exe_url() -> String {
        format!(
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/adpi-service.exe"
        )
    }

    fn routes(include_asset: bool) -> BTreeMap<String, Vec<u8>> {
        let digest = sha256(EXE).to_string();
        let manifest = json!({
            "version": VERSION,
            "channel": "stable",
            "assets": [{ "name": "adpi-service.exe", "url": exe_url(), "size": EXE.len() }],
            "checksums": { "adpi-service.exe": digest },
            "attestation": {
                "predicate_type": "https://slsa.dev/provenance/v1",
                "subjects": [{ "name": "adpi-service.exe", "sha256": digest }],
                "signature": "test-signature"
            }
        })
        .to_string();
        let index = json!({
            "tag_name": format!("v{VERSION}"),
            "draft": false,
            "prerelease": false,
            "assets": [
                { "name": "release.json", "browser_download_url": manifest_url(), "size": manifest.len() },
                { "name": "adpi-service.exe", "browser_download_url": exe_url(), "size": EXE.len() }
            ]
        })
        .to_string();
        let mut routes = BTreeMap::new();
        routes.insert(LATEST_STABLE_RELEASE_URL.to_owned(), index.into_bytes());
        routes.insert(manifest_url(), manifest.into_bytes());
        if include_asset {
            routes.insert(exe_url(), EXE.to_vec());
        }
        routes
    }

    struct FakeTransport {
        routes: BTreeMap<String, Vec<u8>>,
        requests: Vec<String>,
    }

    impl ReleaseTransport for FakeTransport {
        fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
            self.requests.push(request.url.clone());
            self.routes
                .get(&request.url)
                .cloned()
                .map(HttpResponse::ok)
                .ok_or_else(|| UpdateError::Transport(format!("no fake route for {}", request.url)))
        }
    }

    struct AcceptingTrust;

    impl AttestationTrust for AcceptingTrust {
        fn verify(
            &self,
            _statement: &AttestationStatement,
            signature: &str,
        ) -> Result<(), UpdateError> {
            if signature.is_empty() {
                return Err(UpdateError::AttestationSignatureRejected {
                    reason: "empty detached signature".to_owned(),
                });
            }
            Ok(())
        }
    }

    struct Healthy;

    impl SelfTestProbe for Healthy {
        fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
            Ok(())
        }
    }

    const CLI_EXE: &[u8] = b"cli-exe-v2";
    const CLI_SERVICE_EXE: &[u8] = b"service-exe-v2";
    const CLI_SERVICE: &str = "version = 1\n";
    const CLI_DOMAINS: &str = "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    const CLI_STRATEGIES: &str = "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_offset = 1\n";

    /// Release shaped like the final packaging script: flat configs and both
    /// binaries copied from the build output.
    fn cli_release_routes() -> BTreeMap<String, Vec<u8>> {
        let files: [(&str, &[u8]); 5] = [
            ("adpi-cli.exe", CLI_EXE),
            ("adpi-service.exe", CLI_SERVICE_EXE),
            ("service.toml", CLI_SERVICE.as_bytes()),
            ("domains.toml", CLI_DOMAINS.as_bytes()),
            ("strategies.toml", CLI_STRATEGIES.as_bytes()),
        ];
        let mut checksums = serde_json::Map::new();
        let mut assets = Vec::new();
        let mut subjects = Vec::new();
        let mut routes = BTreeMap::new();
        for (name, body) in files {
            let digest = sha256(body).to_string();
            let url = format!(
                "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/{name}"
            );
            checksums.insert(name.to_owned(), json!(digest));
            assets.push(json!({ "name": name, "url": url, "size": body.len() }));
            subjects.push(json!({ "name": name, "sha256": digest }));
            routes.insert(url, body.to_vec());
        }
        let manifest = json!({
            "version": VERSION,
            "channel": "stable",
            "assets": assets,
            "checksums": serde_json::Value::Object(checksums),
            "attestation": {
                "predicate_type": "https://github.com/RomaFka28/AdaptiveDPI/release-attestation/v1",
                "subjects": subjects,
                "signature": "UNSIGNED-DO-NOT-PUBLISH"
            }
        })
        .to_string();

        let mut index_assets = vec![json!({
            "name": "release.json",
            "browser_download_url": manifest_url(),
            "size": manifest.len()
        })];
        for (name, body) in files {
            index_assets.push(json!({
                "name": name,
                "browser_download_url": format!(
                    "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{VERSION}/{name}"
                ),
                "size": body.len()
            }));
        }
        let index = json!({
            "tag_name": format!("v{VERSION}"),
            "draft": false,
            "prerelease": false,
            "assets": index_assets
        })
        .to_string();
        routes.insert(LATEST_STABLE_RELEASE_URL.to_owned(), index.into_bytes());
        routes.insert(manifest_url(), manifest.into_bytes());
        routes
    }

    fn options(root: &Path, check: bool) -> UpdateOptions {
        UpdateOptions {
            check,
            install_root: root.to_path_buf(),
            staging_dir: root.join(DEFAULT_STAGING_DIR_NAME),
            data_root: None,
        }
    }

    fn managed_install(name: &str, version: &str) -> (PathBuf, PathBuf, PathBuf) {
        use adpi_win::installer::{
            INSTALL_RECORD_FILE, INSTALL_RECORD_SCHEMA_VERSION, PRODUCT_NAME,
        };

        let parent = temp_dir(name);
        let root = parent.join("program-files").join(PRODUCT_NAME);
        let data = parent.join("program-data").join(PRODUCT_NAME);
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&data).unwrap();
        let record = json!({
            "schema_version": INSTALL_RECORD_SCHEMA_VERSION,
            "product_version": version,
            "service_name": PRODUCT_NAME,
            "install_id": "test-install",
            "install_root": root,
            "data_root": data,
        });
        fs::write(data.join(INSTALL_RECORD_FILE), record.to_string()).unwrap();
        (parent, root, data)
    }

    fn seed_installed(root: &Path, version: &str) {
        fs::write(root.join("adpi-service.exe"), EXE).unwrap();
        fs::write(
            root.join("install.json"),
            json!({ "version": version, "channel": "stable" }).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn update_options_require_an_explicit_install_root() {
        let command = CliCommand::Update { check: true };
        let error = UpdateOptions::from_command(&command, |_| None).unwrap_err();
        assert!(matches!(error, CliError::Usage(message) if message.contains(INSTALL_ROOT_ENV)));
    }

    #[test]
    fn update_options_default_staging_lives_inside_the_install_root() {
        let command = CliCommand::Update { check: true };
        let options = UpdateOptions::from_command(&command, |key| match key {
            INSTALL_ROOT_ENV => Some(OsString::from("C:\\AdaptiveDPI")),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            options.staging_dir,
            PathBuf::from("C:\\AdaptiveDPI").join(DEFAULT_STAGING_DIR_NAME)
        );
        assert!(options.staging_dir.starts_with(&options.install_root));
    }

    #[test]
    fn update_options_read_environment() {
        let command = CliCommand::Update { check: false };
        let options = UpdateOptions::from_command(&command, |key| match key {
            INSTALL_ROOT_ENV => Some(OsString::from("C:\\AdaptiveDPI")),
            STAGING_DIR_ENV => Some(OsString::from("C:\\AdaptiveDPI\\.staging")),
            _ => None,
        })
        .unwrap();
        assert!(!options.check);
        assert_eq!(options.install_root, PathBuf::from("C:\\AdaptiveDPI"));
        assert_eq!(
            options.staging_dir,
            PathBuf::from("C:\\AdaptiveDPI\\.staging")
        );
    }

    #[test]
    fn a_custom_staging_name_inside_the_root_is_rejected() {
        let root = temp_dir("staging-custom-root");
        let mut options = options(&root, false);
        options.staging_dir = root.join(".other-staging");

        let error = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn staging_outside_the_install_root_is_rejected() {
        let root = temp_dir("prefix-root");
        let outside = temp_dir("prefix-outside");
        let mut options = options(&root, false);
        options.staging_dir = outside.clone();

        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };
        let error = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn staging_path_traversal_and_relative_roots_are_rejected() {
        let root = temp_dir("traversal-root");
        let mut opts = options(&root, false);
        opts.staging_dir = root
            .join(DEFAULT_STAGING_DIR_NAME)
            .join("..")
            .join("..")
            .join("Temp");
        let error = run_update(
            &opts,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));

        let mut relative = options(&root, false);
        relative.install_root = PathBuf::from("AdaptiveDPI");
        relative.staging_dir = PathBuf::from("AdaptiveDPI").join(DEFAULT_STAGING_DIR_NAME);

        let error = run_update(
            &relative,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(matches!(&error, UpdateError::Host(message) if message.contains("staging")));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn release_with_cli_binary_and_flat_configs_installs_into_the_root() {
        let root = temp_dir("cli-assets-root");
        seed_installed(&root, "0.1.0");
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: cli_release_routes(),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("update report");
        assert_eq!(report.status, UpdateStatus::Installed);
        assert_eq!(fs::read(root.join("adpi-cli.exe")).unwrap(), CLI_EXE);
        assert_eq!(
            fs::read(root.join("adpi-service.exe")).unwrap(),
            CLI_SERVICE_EXE
        );
        assert_eq!(
            fs::read_to_string(root.join("strategies.toml")).unwrap(),
            CLI_STRATEGIES
        );
        assert_eq!(
            InstallRoot::new(&root)
                .installed_state()
                .unwrap()
                .unwrap()
                .version,
            ReleaseVersion::new(0, 2, 0)
        );
        assert!(!root.join(".update-backup").exists());
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn corrupt_install_state_blocks_update() {
        let root = temp_dir("corrupt-state");
        fs::write(root.join("install.json"), b"not-json").unwrap();
        let options = options(&root, false);

        let error = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::Parse(message) if message.contains("install state")),
            "unexpected error: {error}"
        );
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn check_mode_does_not_touch_the_installation() {
        let (parent, root, data) = managed_install("check-managed", "0.1.0");
        let mut options = options(&root, true);
        options.data_root = Some(data);
        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        assert!(outcome.check_only);
        assert_eq!(outcome.available, ReleaseVersion::new(0, 2, 0));
        assert!(outcome.report.is_none());
        assert_eq!(outcome.exit_code(), ExitCode::Ok);
        assert!(outcome.to_json().contains("\"available\":\"0.2.0\""));
        assert!(!root.join("install.json").exists());
        assert!(!root.join("adpi-service.exe").exists());
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn check_mode_does_not_advertise_an_older_release() {
        let root = temp_dir("check-older-root");
        seed_installed(&root, "0.3.0");
        let options = options(&root, true);
        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.clone().expect("an up-to-date report");
        assert_eq!(report.status, UpdateStatus::UpToDate);
        assert_eq!(outcome.available, ReleaseVersion::new(0, 3, 0));
        assert_eq!(outcome.summary(), "0.3.0 is already up to date");

        let _ = fs::remove_dir_all(root);
    }

    /// Public point of the CLI attestation vector key. The matching private
    /// key was only ever an ephemeral CNG key and is not part of the tree.
    const CLI_VECTOR_PUBLIC_KEY: &str = "0408f4aebf6b4b403cc1f1d4e898cd09ce85733b9186456ce36970868baf7b91f01fb05d058e509cb22de362e161a4519a1e89716745a391465043381bda80a0b9";
    /// Signature over the canonical bytes of cli_vector_statement().
    const CLI_VECTOR_SIGNATURE: &str = "fa6ec8c870c17a5ffbad59761f0bd5831b1ec8d1000752525f31d206dd326cb5b0c1b748964d9efff124c9128eb18677131bdc010616caa1f546f1d6c7923147";
    /// Digest covered by the CLI vector statement (sha256 of "test").
    const CLI_VECTOR_DIGEST: &str =
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn cli_vector_statement() -> AttestationStatement {
        AttestationStatement {
            version: ReleaseVersion::new(0, 2, 0),
            channel: ReleaseChannel::parse("stable").unwrap(),
            subjects: vec![AttestationSubject {
                name: "adpi-service.exe".to_owned(),
                sha256: Sha256Digest::parse_hex(CLI_VECTOR_DIGEST).unwrap(),
            }],
        }
    }

    #[test]
    fn production_trust_uses_the_owner_supplied_key() {
        let pinned = PINNED_RELEASE_PUBLIC_KEY.expect("the owner key is pinned");
        assert_eq!(pinned.len(), 130, "an uncompressed P-256 point is 65 bytes");
        assert!(pinned.starts_with("04"), "the point must be uncompressed");
        P256AttestationTrust::production().expect("the pinned key must build the trust anchor");
    }

    #[test]
    fn pinned_trust_accepts_the_signed_statement() {
        let trust = P256AttestationTrust::with_public_key(CLI_VECTOR_PUBLIC_KEY);
        trust
            .verify(&cli_vector_statement(), CLI_VECTOR_SIGNATURE)
            .unwrap();
    }

    #[test]
    fn pinned_trust_rejects_a_tampered_statement() {
        let trust = P256AttestationTrust::with_public_key(CLI_VECTOR_PUBLIC_KEY);
        let mut statement = cli_vector_statement();
        statement.version = ReleaseVersion::new(0, 3, 0);

        let error = trust.verify(&statement, CLI_VECTOR_SIGNATURE).unwrap_err();
        assert!(
            matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn pinned_trust_rejects_malformed_signatures() {
        let trust = P256AttestationTrust::with_public_key(CLI_VECTOR_PUBLIC_KEY);
        for signature in ["", "not-hex", &CLI_VECTOR_SIGNATURE[..126]] {
            let error = trust
                .verify(&cli_vector_statement(), signature)
                .unwrap_err();
            assert!(
                matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
                "unexpected error for {signature:?}: {error}"
            );
        }
    }

    #[test]
    fn a_malformed_pinned_key_is_refused_at_construction() {
        for key in ["", "04", &CLI_VECTOR_PUBLIC_KEY[2..], "zz"] {
            assert!(
                P256AttestationTrust::from_public_key(key).is_err(),
                "key {key:?} must be refused"
            );
        }
    }

    #[test]
    fn winhttp_transport_refuses_a_foreign_url_before_any_socket() {
        let mut transport = WinHttpReleaseTransport::new();
        for url in [
            "https://evil.example/adpi-service.exe",
            "http://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
            "https://api.github.com/repos/evil/AdaptiveDPI/releases/latest",
            "https://github.com:8443/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        ] {
            let error = transport.get(&HttpRequest::get(url)).unwrap_err();
            assert!(
                matches!(&error, UpdateError::Transport(_)),
                "unexpected error for {url}: {error}"
            );
            assert!(error.to_string().contains("release URL"), "{error}");
        }
    }

    #[test]
    fn check_only_never_reports_an_unverified_release_as_available() {
        let root = temp_dir("check-unsigned");
        seed_installed(&root, "0.1.0");
        let options = options(&root, true);

        let error = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &FailClosedTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
            "unexpected error: {error}"
        );
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn up_to_date_is_never_reported_for_an_unverified_release() {
        let root = temp_dir("up-to-date-unsigned");
        seed_installed(&root, VERSION);
        let options = options(&root, false);

        let error = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &FailClosedTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::AttestationSignatureRejected { .. }),
            "unexpected error: {error}"
        );
        assert!(!root.join(UPDATE_LOCK_FILE).exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn installed_state_comes_from_the_install_root() {
        let root = temp_dir("installed-root");
        seed_installed(&root, "0.2.0");
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: routes(false),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("up-to-date report");
        assert_eq!(report.status, UpdateStatus::UpToDate);
        assert_eq!(report.installed_version, ReleaseVersion::new(0, 2, 0));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());
        assert!(!root.join(".update-backup").exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn apply_mode_installs_into_the_configured_root() {
        let root = temp_dir("apply-root");
        fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
        fs::write(
            root.join("install.json"),
            json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
        )
        .unwrap();
        let options = options(&root, false);
        let transport = FakeTransport {
            routes: routes(true),
            requests: Vec::new(),
        };

        let outcome = run_update(
            &options,
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        let report = outcome.report.expect("update report");
        assert_eq!(report.status, UpdateStatus::Installed);
        assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), EXE);
        let state = InstallRoot::new(&root).installed_state().unwrap();
        assert_eq!(state.unwrap().version, ReleaseVersion::new(0, 2, 0));
        assert!(!root.join(UPDATE_LOCK_FILE).exists());
        // A committed update drops the rollback backup instead of leaving it
        // behind in the protected install root.
        assert!(!root.join(".update-backup").exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn update_token_from_environment_is_optional_and_trimmed() {
        assert_eq!(sanitize_update_token(None), None);
        assert_eq!(
            sanitize_update_token(Some(std::ffi::OsString::from("   "))),
            None
        );
        assert_eq!(
            sanitize_update_token(Some(std::ffi::OsString::from("  ghp_abc123  "))),
            Some("ghp_abc123".to_owned())
        );
    }

    #[test]
    fn a_fresh_install_takes_its_version_from_the_installer_record() {
        let (parent, root, data) = managed_install("installer-record", "0.3.0");
        let mut options = options(&root, true);
        options.data_root = Some(data);

        let outcome = run_update(
            &options,
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap();

        // The record is newer than the offered release, so check mode must
        // report it as installed instead of treating the root as 0.0.0.
        assert_eq!(outcome.available, ReleaseVersion::new(0, 3, 0));
        let report = outcome.report.expect("up-to-date report");
        assert_eq!(report.status, UpdateStatus::UpToDate);
        assert_eq!(report.installed_version, ReleaseVersion::new(0, 3, 0));
        assert!(!root.join("install.json").exists());

        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn conflicting_managed_and_legacy_versions_are_rejected_before_fetching_metadata() {
        let (parent, root, data) = managed_install("conflicting-record", "0.3.0");
        seed_installed(&root, "0.4.0");
        let mut options = options(&root, true);
        options.data_root = Some(data);

        let error = run_update(
            &options,
            FakeTransport {
                routes: BTreeMap::new(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(
            matches!(error, UpdateError::Host(message) if message.contains("conflicting installed versions"))
        );
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn an_unconfirmed_running_version_cannot_be_reported_up_to_date() {
        struct WrongVersion;
        impl SelfTestProbe for WrongVersion {
            fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
                Err(UpdateError::Host(
                    "observed service version is 0.1.0".into(),
                ))
            }
        }

        let root = temp_dir("unconfirmed-up-to-date");
        seed_installed(&root, VERSION);
        for check in [true, false] {
            let result = run_update(
                &options(&root, check),
                FakeTransport {
                    routes: routes(false),
                    requests: Vec::new(),
                },
                &AcceptingTrust,
                FakeControl::new(),
                WrongVersion,
            );
            assert!(
                matches!(result, Err(error) if error.to_string().contains("observed service version"))
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn an_unknown_installed_version_is_refused_instead_of_assuming_zero() {
        let root = temp_dir("unknown-version-root");

        let error = run_update(
            &options(&root, true),
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::InstalledVersionUnknown),
            "unexpected error: {error}"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_pending_rollback_backup_is_not_reported_as_up_to_date() {
        let root = temp_dir("pending-rollback");
        seed_installed(&root, VERSION);
        let backup = root.join(UPDATE_BACKUP_DIR).join(VERSION);
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("adpi-service.exe"), b"old").unwrap();
        fs::write(backup.join(".rollback-pending"), b"pending").unwrap();

        let error = run_update(
            &options(&root, false),
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::PendingRollback { version, .. } if *version == ReleaseVersion::new(0, 2, 0)),
            "unexpected error: {error}"
        );
        assert!(error.to_string().contains("rollback-restore"), "{error}");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn check_rejects_an_update_started_while_metadata_is_read() {
        struct StartingUpdate {
            inner: FakeTransport,
            intent: PathBuf,
        }

        impl ReleaseTransport for StartingUpdate {
            fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
                fs::write(&self.intent, b"pending").unwrap();
                self.inner.get(request)
            }
        }

        let root = temp_dir("check-concurrent-update");
        seed_installed(&root, VERSION);
        let transport = StartingUpdate {
            inner: FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            intent: root.join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE),
        };
        let error = run_update(
            &options(&root, true),
            transport,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();
        assert!(
            matches!(error, UpdateError::Host(message) if message.contains("interrupted update lifecycle"))
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_marker_in_another_version_backup_is_still_pending() {
        let root = temp_dir("pending-other-version");
        // The record still names the old version: the marker sits under the
        // target backup of the attempt that failed before install.json moved.
        seed_installed(&root, "0.1.0");
        let backup = root.join(UPDATE_BACKUP_DIR).join(VERSION);
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join(".rollback-pending"), b"pending").unwrap();

        let error = run_update(
            &options(&root, false),
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(&error, UpdateError::PendingRollback { version, .. } if *version == ReleaseVersion::new(0, 2, 0)),
            "unexpected error: {error}"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_leftover_backup_without_a_marker_does_not_block() {
        let root = temp_dir("leftover-backup");
        seed_installed(&root, VERSION);
        let backup = root.join(UPDATE_BACKUP_DIR).join(VERSION);
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("adpi-service.exe"), b"old").unwrap();

        // A failed commit after a successful update leaves the same backup,
        // but no rollback ever started: the next run must not refuse.
        let outcome = run_update(
            &options(&root, true),
            FakeTransport {
                routes: routes(false),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .expect("a leftover backup is not a pending rollback");
        assert_eq!(
            outcome.report.expect("report").status,
            UpdateStatus::UpToDate
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_downgrade_is_refused_before_any_asset_is_staged() {
        let root = temp_dir("downgrade-before-staging");
        seed_installed(&root, "0.3.0");

        let error = run_update(
            &options(&root, false),
            FakeTransport {
                routes: routes(true),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .unwrap_err();

        assert!(
            matches!(
                &error,
                UpdateError::Downgrade { current, target }
                    if *current == ReleaseVersion::new(0, 3, 0)
                        && *target == ReleaseVersion::new(0, 2, 0)
            ),
            "unexpected error: {error}"
        );
        let staging = root.join(DEFAULT_STAGING_DIR_NAME);
        assert!(
            !staging.exists() || fs::read_dir(&staging).unwrap().next().is_none(),
            "a downgrade must be refused before the payload is staged"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn run_setup_update_downloads_when_newer_and_reports_up_to_date_otherwise() {
        let setup_bytes = b"MZ-setup-test-payload".to_vec();
        let setup_hash = adpi_service::update::sha256(&setup_bytes).to_string();
        let setup_browser_url =
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v1.4.0/AdaptiveDPI-Setup.exe";
        let setup_api_url =
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/4202";
        let manifest_api_url =
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/4201";
        let manifest_json = format!(
            r#"{{
                "version": "1.4.0",
                "channel": "stable",
                "assets": [{{
                    "name": "AdaptiveDPI-Setup.exe",
                    "url": "{setup_browser_url}",
                    "size": {}
                }}],
                "checksums": {{
                    "AdaptiveDPI-Setup.exe": "{setup_hash}"
                }},
                "attestation": {{
                    "predicate_type": "https://adaptivedpi.local/release/v1",
                    "subjects": [{{
                        "name": "AdaptiveDPI-Setup.exe",
                        "sha256": "{setup_hash}"
                    }}],
                    "signature": "ok-sig"
                }}
            }}"#,
            setup_bytes.len()
        );
        let index_json = format!(
            r#"{{
                "tag_name": "v1.4.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    {{
                        "name": "setup-release.json",
                        "url": "{manifest_api_url}",
                        "browser_download_url": "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v1.4.0/setup-release.json",
                        "size": {}
                    }},
                    {{
                        "name": "AdaptiveDPI-Setup.exe",
                        "url": "{setup_api_url}",
                        "browser_download_url": "{setup_browser_url}",
                        "size": {}
                    }}
                ]
            }}"#,
            manifest_json.len(),
            setup_bytes.len()
        );

        let mut routes_map = std::collections::BTreeMap::new();
        routes_map.insert(
            adpi_service::update::LATEST_STABLE_RELEASE_URL.to_owned(),
            index_json.into_bytes(),
        );
        routes_map.insert(manifest_api_url.to_owned(), manifest_json.into_bytes());
        routes_map.insert(setup_api_url.to_owned(), setup_bytes.clone());

        let dest = temp_dir("setup-update-ok");
        let outcome = run_setup_update(
            &ReleaseVersion::new(1, 3, 0),
            FakeTransport {
                routes: routes_map.clone(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            outcome,
            SetupUpdateOutcome::Downloaded {
                version: ReleaseVersion::new(1, 4, 0),
                setup_path: dest.join("AdaptiveDPI-Setup-v1.4.0.exe"),
            }
        );
        assert_eq!(
            fs::read(dest.join("AdaptiveDPI-Setup-v1.4.0.exe")).unwrap(),
            setup_bytes
        );

        let up_to_date = run_setup_update(
            &ReleaseVersion::new(1, 4, 0),
            FakeTransport {
                routes: routes_map.clone(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            up_to_date,
            SetupUpdateOutcome::UpToDate {
                version: ReleaseVersion::new(1, 4, 0),
            }
        );

        // Missing setup-release.json
        let mut missing_routes = std::collections::BTreeMap::new();
        missing_routes.insert(
            adpi_service::update::LATEST_STABLE_RELEASE_URL.to_owned(),
            br#"{"tag_name":"v1.4.0","draft":false,"prerelease":false,"assets":[]}"#.to_vec(),
        );
        let err = run_setup_update(
            &ReleaseVersion::new(1, 3, 0),
            FakeTransport {
                routes: missing_routes,
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            UpdateError::MissingAsset(name) if name == adpi_service::update::SETUP_MANIFEST_ASSET
        ));

        // Downgrade (current > release) must not download the older installer.
        let mut downgrade_routes = routes_map.clone();
        downgrade_routes.remove(setup_api_url);
        let downgrade = run_setup_update(
            &ReleaseVersion::new(1, 5, 0),
            FakeTransport {
                routes: downgrade_routes,
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            downgrade,
            SetupUpdateOutcome::UpToDate {
                version: ReleaseVersion::new(1, 5, 0),
            }
        );

        // Component alignment matrix (remote = 1.4.0):
        // Case 1: remote == max && min < max -> downloads 1.4.0 to align lagging component.
        let align = run_setup_update_for_versions(
            &ReleaseVersion::new(1, 4, 0),
            &ReleaseVersion::new(1, 3, 0),
            FakeTransport {
                routes: routes_map.clone(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            align,
            SetupUpdateOutcome::Downloaded {
                version: ReleaseVersion::new(1, 4, 0),
                setup_path: dest.join("AdaptiveDPI-Setup-v1.4.0.exe"),
            }
        );

        // Case 2: remote == max && min == max -> UpToDate.
        let aligned = run_setup_update_for_versions(
            &ReleaseVersion::new(1, 4, 0),
            &ReleaseVersion::new(1, 4, 0),
            FakeTransport {
                routes: routes_map.clone(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            aligned,
            SetupUpdateOutcome::UpToDate {
                version: ReleaseVersion::new(1, 4, 0),
            }
        );

        // Case 3: remote < max && remote > min -> MUST NOT downgrade.
        let mut no_downgrade_routes = routes_map.clone();
        no_downgrade_routes.remove(setup_api_url);
        let no_downgrade = run_setup_update_for_versions(
            &ReleaseVersion::new(1, 5, 0),
            &ReleaseVersion::new(1, 3, 0),
            FakeTransport {
                routes: no_downgrade_routes,
                requests: Vec::new(),
            },
            &AcceptingTrust,
            &dest,
        )
        .unwrap();
        assert_eq!(
            no_downgrade,
            SetupUpdateOutcome::UpToDate {
                version: ReleaseVersion::new(1, 5, 0),
            }
        );

        // Invalid signature must fail closed before downloading installer bytes.
        struct RejectingSetupTrust;
        impl AttestationTrust for RejectingSetupTrust {
            fn verify(
                &self,
                _statement: &AttestationStatement,
                _signature: &str,
            ) -> Result<(), UpdateError> {
                Err(UpdateError::AttestationSignatureRejected {
                    reason: "invalid signature".to_owned(),
                })
            }
        }
        let mut sig_routes = routes_map;
        sig_routes.remove(setup_api_url);
        let sig_err = run_setup_update(
            &ReleaseVersion::new(1, 3, 0),
            FakeTransport {
                routes: sig_routes,
                requests: Vec::new(),
            },
            &RejectingSetupTrust,
            &dest,
        );
        assert!(matches!(
            sig_err,
            Err(UpdateError::AttestationSignatureRejected { .. })
        ));

        let _ = fs::remove_dir_all(dest);
    }

    #[test]
    fn update_outcome_json_roundtrips_all_statuses() {
        let cases = [
            UpdateOutcome {
                check_only: true,
                available: ReleaseVersion::new(2, 0, 0),
                report: None,
            },
            UpdateOutcome {
                check_only: false,
                available: ReleaseVersion::new(2, 0, 0),
                report: Some(UpdateReport {
                    status: UpdateStatus::Installed,
                    previous_version: ReleaseVersion::new(1, 0, 0),
                    installed_version: ReleaseVersion::new(2, 0, 0),
                    rollback: RollbackOutcome::NotNeeded,
                }),
            },
            UpdateOutcome {
                check_only: true,
                available: ReleaseVersion::new(1, 0, 0),
                report: Some(UpdateReport {
                    status: UpdateStatus::UpToDate,
                    previous_version: ReleaseVersion::new(1, 0, 0),
                    installed_version: ReleaseVersion::new(1, 0, 0),
                    rollback: RollbackOutcome::NotNeeded,
                }),
            },
            UpdateOutcome {
                check_only: false,
                available: ReleaseVersion::new(2, 0, 0),
                report: Some(UpdateReport {
                    status: UpdateStatus::RolledBack,
                    previous_version: ReleaseVersion::new(1, 0, 0),
                    installed_version: ReleaseVersion::new(1, 0, 0),
                    rollback: RollbackOutcome::Restored {
                        version: ReleaseVersion::new(1, 0, 0),
                        reason: "self-test failed".to_owned(),
                    },
                }),
            },
            UpdateOutcome {
                check_only: false,
                available: ReleaseVersion::new(2, 0, 0),
                report: Some(UpdateReport {
                    status: UpdateStatus::RollbackFailed,
                    previous_version: ReleaseVersion::new(1, 0, 0),
                    installed_version: ReleaseVersion::new(1, 0, 0),
                    rollback: RollbackOutcome::Failed {
                        reason: "boom".to_owned(),
                        error: "restore failed".to_owned(),
                    },
                }),
            },
        ];
        for expected in cases {
            let encoded = expected.to_json();
            let decoded = UpdateOutcome::from_json(&encoded).expect("roundtrip succeeds");
            assert_eq!(decoded, expected);
        }
    }

    struct RecordingHandoff {
        calls: Vec<(PathBuf, PathBuf)>,
        response: HandoffOutcome,
    }

    impl StagedHandoff for RecordingHandoff {
        fn run(
            &mut self,
            staged_cli: &Path,
            attempt_dir: &Path,
            _options: &UpdateOptions,
        ) -> Result<HandoffOutcome, UpdateError> {
            self.calls
                .push((staged_cli.to_path_buf(), attempt_dir.to_path_buf()));
            Ok(self.response.clone())
        }
    }

    #[test]
    fn run_update_with_handoff_delegates_returns_rolled_back_and_falls_back_on_unsupported() {
        // Completed (RolledBack) must be returned as-is without retrying.
        let root = temp_dir("handoff-rolled-back");
        seed_installed(&root, "0.1.0");
        let rolled_back = UpdateOutcome {
            check_only: false,
            available: ReleaseVersion::new(0, 2, 0),
            report: Some(UpdateReport {
                status: UpdateStatus::RolledBack,
                previous_version: ReleaseVersion::new(0, 1, 0),
                installed_version: ReleaseVersion::new(0, 1, 0),
                rollback: RollbackOutcome::Restored {
                    version: ReleaseVersion::new(0, 1, 0),
                    reason: "self-test failed".to_owned(),
                },
            }),
        };
        let mut handoff = RecordingHandoff {
            calls: Vec::new(),
            response: HandoffOutcome::Completed(rolled_back.clone()),
        };
        let outcome = run_update_with_handoff(
            &options(&root, false),
            FakeTransport {
                routes: cli_release_routes(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
            &mut handoff,
        )
        .expect("rolled back outcome returned directly");
        assert_eq!(outcome, rolled_back);
        assert_eq!(handoff.calls.len(), 1);
        let (cli_path, attempt_dir) = &handoff.calls[0];
        assert_eq!(cli_path, &attempt_dir.join("adpi-cli.exe"));
        assert_eq!(
            attempt_dir.parent(),
            Some(options(&root, false).staging_dir.as_path())
        );
        let _ = fs::remove_dir_all(&root);

        // Unsupported falls back to in-process install.
        let root = temp_dir("handoff-fallback");
        seed_installed(&root, "0.1.0");
        let mut handoff = RecordingHandoff {
            calls: Vec::new(),
            response: HandoffOutcome::Unsupported,
        };
        let outcome = run_update_with_handoff(
            &options(&root, false),
            FakeTransport {
                routes: cli_release_routes(),
                requests: Vec::new(),
            },
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
            &mut handoff,
        )
        .expect("unsupported falls back to in-process install");
        assert_eq!(handoff.calls.len(), 1);
        assert_eq!(
            outcome.report.as_ref().map(|r| r.status),
            Some(UpdateStatus::Installed)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn run_apply_staged_rejects_bad_paths_bad_sig_tampering_and_replaces_running_cli() {
        let root = temp_dir("apply-staged-e2e");
        seed_installed(&root, "0.1.0");
        fs::write(root.join("adpi-cli.exe"), b"old-cli-v1").unwrap();
        let opts = options(&root, false);

        // Rejects attempt_dir outside staging_dir (.. and sibling).
        let outside = root.join("sibling");
        fs::create_dir_all(&outside).unwrap();
        assert!(run_apply_staged(
            &opts,
            &outside,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .is_err());
        let dotdot = opts.staging_dir.join("..").join("sibling");
        assert!(
            run_apply_staged(&opts, &dotdot, &AcceptingTrust, FakeControl::new(), Healthy,)
                .is_err()
        );

        // Stage a valid attempt using stage_for_handoff.
        let mut client = adpi_service::update::ReleaseClient::new(FakeTransport {
            routes: cli_release_routes(),
            requests: Vec::new(),
        });
        let metadata = client.latest_stable().unwrap();
        let staged = client
            .stage_for_handoff(&metadata, &opts.staging_dir, &AcceptingTrust)
            .expect("stage_for_handoff succeeds");

        // Rejects invalid signature.
        struct RejectTrust;
        impl AttestationTrust for RejectTrust {
            fn verify(
                &self,
                _statement: &AttestationStatement,
                _signature: &str,
            ) -> Result<(), UpdateError> {
                Err(UpdateError::AttestationSignatureRejected {
                    reason: "bad p256 sig".to_owned(),
                })
            }
        }
        assert!(matches!(
            run_apply_staged(
                &opts,
                &staged.directory,
                &RejectTrust,
                FakeControl::new(),
                Healthy,
            ),
            Err(UpdateError::AttestationSignatureRejected { .. })
        ));

        // Rejects tampered file (same length so SHA-256 mismatch is exercised).
        let cli_asset = staged.directory.join("adpi-cli.exe");
        let original_cli = fs::read(&cli_asset).unwrap();
        let mut tampered_cli = original_cli.clone();
        tampered_cli[0] ^= 0xff;
        fs::write(&cli_asset, &tampered_cli).unwrap();
        assert!(matches!(
            run_apply_staged(
                &opts,
                &staged.directory,
                &AcceptingTrust,
                FakeControl::new(),
                Healthy,
            ),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
        fs::write(&cli_asset, original_cli).unwrap();

        // End-to-end apply succeeds and replaces install_root/adpi-cli.exe.
        let outcome = run_apply_staged(
            &opts,
            &staged.directory,
            &AcceptingTrust,
            FakeControl::new(),
            Healthy,
        )
        .expect("run_apply_staged installs successfully");
        assert_eq!(
            outcome.report.as_ref().map(|r| r.status),
            Some(UpdateStatus::Installed)
        );
        assert_eq!(fs::read(root.join("adpi-cli.exe")).unwrap(), CLI_EXE);

        let _ = fs::remove_dir_all(&root);
    }
}
