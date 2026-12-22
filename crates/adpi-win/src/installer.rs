//! Installer orchestration behind a narrow host port.
//!
//! The module owns ordering and rollback: elevation, source files, config
//! validation and the duplicate-service check all run before anything is
//! written. Every mutation is recorded, and a failure removes only the
//! artifacts this install created. Windows ACL, owner.sid and Event Log
//! details are delegated to [InstallerHost], so the orchestration tests run
//! with a fake host and never touch a real service or the registry.
//!
//! Layout mirrors the installer contract:
//!
//! - `%ProgramFiles%\AdaptiveDPI\adpi-service.exe`
//! - `%ProgramData%\AdaptiveDPI\service.toml`, `domains.toml`, `strategies.toml`
//! - `%ProgramData%\AdaptiveDPI\owner.sid`
//! - `%ProgramData%\AdaptiveDPI\install.json` (written after SCM create)

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use adpi_config::{
    validate_bundle, ConfigBundle, DOMAINS_FILE, SERVICE_FILE, STRATEGIES_FILE, UPDATE_BACKUP_DIR,
    UPDATE_LOCK_FILE, UPDATE_PAYLOAD_FILES, UPDATE_STAGING_DIR, UPDATE_STATE_FILE,
};
use adpi_ipc::PipeAcl;
use serde::{Deserialize, Serialize};

use crate::service::SERVICE_NAME;
use crate::service_manager::{
    Scm, ServiceControl, ServiceControlError, ServiceState, SERVICE_POLL_INTERVAL,
    SERVICE_WAIT_TIMEOUT,
};

/// Product directory name below the program files and program data bases.
pub const PRODUCT_NAME: &str = SERVICE_NAME;

/// Name of the service executable inside the install root.
pub use adpi_config::SERVICE_BINARY_FILE;

/// Name of the install record inside the data root.
pub const INSTALL_RECORD_FILE: &str = "install.json";

/// Name of the interactive user SID file inside the data root.
pub const OWNER_SID_FILE: &str = "owner.sid";

/// Schema version understood by this installer.
pub const INSTALL_RECORD_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of `install.json`.
pub const INSTALL_RECORD_MAX_BYTES: u64 = 8 * 1024;

/// Maximum accepted length of the per-install Event Log marker.
pub const MAX_INSTALL_ID_BYTES: usize = 64;

/// Configuration documents copied into the data root.
pub const CONFIG_FILES: [&str; 3] = [SERVICE_FILE, DOMAINS_FILE, STRATEGIES_FILE];

/// User-mode WinDivert DLL copied into the install root.
///
/// The WinDivert payload is optional, but its file names are part of the
/// install-root contract shared with the window's cleanup gate, so the names
/// live in this cross-platform module instead of the Windows host.
pub const WINDIVERT_DLL_FILE: &str = "WinDivert.dll";

/// x64 WinDivert driver copied into the install root.
pub const WINDIVERT_SYS_FILE: &str = "WinDivert64.sys";

/// SCM and registry name of the WinDivert kernel driver service.
///
/// The user-mode WinDivert library creates the service when it first loads
/// the driver, so the name is fixed by upstream and not derived from this
/// product's service name.
pub const WINDIVERT_DRIVER_SERVICE_NAME: &str = "WinDivert";

/// LGPL licence document copied into the install root.
pub const WINDIVERT_LICENSE_FILE: &str = "LICENSE";

/// Upstream notice document copied into the install root.
pub const WINDIVERT_NOTICE_FILE: &str = "WinDivert-NOTICE.txt";

/// LGPL written-offer document copied into the install root.
pub const WINDIVERT_SOURCE_OFFER_FILE: &str = "WinDivert-SOURCE-OFFER.txt";

/// Install record for the WinDivert files, stored in the data root.
pub const WINDIVERT_RECORD_FILE: &str = "windivert.json";

/// Names of the package files copied into the install root.
pub const WINDIVERT_INSTALL_ROOT_FILE_NAMES: [&str; 5] = [
    WINDIVERT_DLL_FILE,
    WINDIVERT_SYS_FILE,
    WINDIVERT_LICENSE_FILE,
    WINDIVERT_NOTICE_FILE,
    WINDIVERT_SOURCE_OFFER_FILE,
];

/// Names this installer may add to the data root.
pub const WINDIVERT_DATA_ROOT_FILE_NAMES: [&str; 1] = [WINDIVERT_RECORD_FILE];

/// Returns the install-root entries owned by the WinDivert install.
#[must_use]
pub const fn windivert_install_root_file_names() -> &'static [&'static str] {
    &WINDIVERT_INSTALL_ROOT_FILE_NAMES
}

/// Returns the data-root entries owned by the WinDivert install record.
#[must_use]
pub const fn windivert_data_root_file_names() -> &'static [&'static str] {
    &WINDIVERT_DATA_ROOT_FILE_NAMES
}

/// Directory with the rolling audit log below the data root.
const LOG_DIRECTORY: &str = "logs";

/// Service-state files that the config store may leave in the data root.
const SERVICE_STATE_FILES: [&str; 2] = [adpi_config::ACTIVE_FILE_NAME, adpi_config::LOCK_FILE_NAME];

/// Learned-selection state written by the running service. The names come
/// from the writer itself so a rename cannot quietly break uninstall.
const LEARNED_STATE_FILES: [&str; 3] = [
    adpi_core::learned::LEARNED_STATE_FILE,
    adpi_core::learned::LEARNED_LOCK_FILE,
    adpi_core::learned::LEARNED_TAKEOVER_FILE,
];

/// Files the rolling audit log may leave in the log directory.
fn log_file_names() -> [String; 3] {
    [
        crate::audit::DEFAULT_LOG_FILE.to_owned(),
        format!(
            "{}{}",
            crate::audit::DEFAULT_LOG_FILE,
            crate::audit::ROTATED_SUFFIX
        ),
        crate::audit::ROTATION_LOCK_FILE.to_owned(),
    ]
}

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Service-account SIDs that cannot own the interactive user pipe.
const SERVICE_ACCOUNT_SIDS: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

/// Inputs of one install or uninstall operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOptions {
    /// Portable package directory with the service binary and TOML files.
    pub source_dir: PathBuf,
    /// Base directory for program files, usually `%ProgramFiles%`.
    pub program_files_dir: PathBuf,
    /// Base directory for program data, usually `%ProgramData%`.
    pub program_data_dir: PathBuf,
}

impl InstallOptions {
    /// Install root: `program_files_dir\AdaptiveDPI`.
    #[must_use]
    pub fn install_root(&self) -> PathBuf {
        self.program_files_dir.join(PRODUCT_NAME)
    }

    /// Data root: `program_data_dir\AdaptiveDPI`.
    #[must_use]
    pub fn data_root(&self) -> PathBuf {
        self.program_data_dir.join(PRODUCT_NAME)
    }
}

/// Persisted proof of what this installer created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRecord {
    /// Record schema version; uninstall accepts only
    /// [INSTALL_RECORD_SCHEMA_VERSION].
    pub schema_version: u32,
    /// Version of the product that performed the install.
    pub product_version: String,
    /// Registered SCM service name.
    pub service_name: String,
    /// Per-install identifier written into the Event Log source.
    ///
    /// The marker records which install created the source. Ownership is
    /// proven by the registered message file naming this install's service
    /// binary, so a stale marker from an earlier install of the same root can
    /// still be adopted or removed. A source whose message file points
    /// elsewhere is foreign and is never modified.
    pub install_id: String,
    /// Directory that holds the service binary.
    pub install_root: PathBuf,
    /// Directory that holds configuration, `owner.sid` and this record.
    pub data_root: PathBuf,
}

impl InstallRecord {
    /// Checks the record against the expected schema, service and paths.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::InstallRecord] for any mismatch, so an
    /// uninstall never deletes files owned by a different install.
    pub fn validate(&self, options: &InstallOptions) -> Result<(), ServiceControlError> {
        if self.schema_version != INSTALL_RECORD_SCHEMA_VERSION {
            return Err(record_error(format!(
                "unsupported schema version {}; expected {INSTALL_RECORD_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.service_name != SERVICE_NAME {
            return Err(record_error(format!(
                "service name {:?} does not match {SERVICE_NAME:?}",
                self.service_name
            )));
        }
        if !valid_install_id(&self.install_id) {
            return Err(record_error(format!(
                "install id {:?} is not a valid Event Log marker",
                self.install_id
            )));
        }
        if self.install_root != options.install_root() {
            return Err(record_error(format!(
                "install root {} does not match the expected {}",
                self.install_root.display(),
                options.install_root().display()
            )));
        }
        if self.data_root != options.data_root() {
            return Err(record_error(format!(
                "data root {} does not match the expected {}",
                self.data_root.display(),
                options.data_root().display()
            )));
        }
        Ok(())
    }
}

/// Result of a successful install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReport {
    /// Directory that holds the service binary.
    pub install_root: PathBuf,
    /// Directory that holds configuration and state.
    pub data_root: PathBuf,
    /// SCM state observed after registration; install never starts the
    /// service.
    pub service_state: ServiceState,
}

/// Result of a successful uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallReport {
    /// Directory whose owned files were removed.
    pub install_root: PathBuf,
    /// Directory whose owned files were removed.
    pub data_root: PathBuf,
    /// Files the host preserved because they are foreign or modified.
    pub preserved_files: Vec<String>,
}

/// Files removed or preserved by a host-specific optional payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertRemoval {
    /// Owned files removed by this call.
    pub removed: Vec<String>,
    /// Foreign or modified files left in place.
    pub preserved: Vec<String>,
}

/// Narrow port to the WinDivert kernel driver service.
///
/// The uninstaller reaches a driver only through this port, so its detach
/// controller is driven by a fake in tests and never opens a real SCM or
/// registry in them. The Windows host implements it over the local SCM and
/// the `HKLM\SYSTEM\CurrentControlSet\Services\WinDivert` key.
pub trait WindivertDriver {
    /// Registered `ImagePath` of the driver service.
    ///
    /// `None` means the key, the value or the access to it is unavailable;
    /// an unreadable value must never authorize touching the driver. An
    /// error is reserved for a failure the caller must abort on.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError] when the value cannot be read and the
    /// caller must not continue.
    fn image_path(&self) -> Result<Option<String>, ServiceControlError>;
    /// Current driver service state, or [ServiceControlError::NotFound] when
    /// the service is not registered.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::NotFound] for a missing service and any
    /// SCM error for an unreadable state.
    fn query(&self) -> Result<ServiceState, ServiceControlError>;
    /// Requests a stop of the driver service.
    ///
    /// # Errors
    ///
    /// Returns any SCM error; the caller reconciles one query before it
    /// treats the command as failed.
    fn stop(&self) -> Result<(), ServiceControlError>;
    /// Deletes the driver service registration.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::NotFound] for a missing service and any
    /// SCM error for a failed delete.
    fn delete(&self) -> Result<(), ServiceControlError>;
}

/// Stops and deletes the WinDivert driver only when it belongs to this
/// install.
///
/// The registered `ImagePath` is the authorization: only an exact match
/// with `install_root\WinDivert64.sys` lets this function touch the
/// service. A missing key or value, an unreadable value, a relative or
/// otherwise unprovable path and any other image path are a no-op, so a
/// foreign driver (for example zapret's) is never stopped or deleted. A
/// missing service is success, so a repeated uninstall stays idempotent.
///
/// The stop is confirmed with a query before the registration is deleted,
/// and a timeout is returned before the registration or any file is touched,
/// so the next elevated run can retry.
///
/// # Errors
///
/// - [ServiceControlError::StopTimeout] when the driver does not reach
///   `Stopped` within `timeout`; nothing was deleted then.
/// - Any SCM error from a query, stop or delete that is not "already
///   absent".
pub fn detach_owned_windivert_driver(
    driver: &dyn WindivertDriver,
    install_root: &Path,
    environment: impl Fn(&str) -> Option<String>,
    timeout: Duration,
) -> Result<(), ServiceControlError> {
    let Some(image_path) = driver.image_path()? else {
        return Ok(());
    };
    if !windivert_driver_matches_install(&image_path, install_root, environment) {
        return Ok(());
    }
    match driver.query() {
        Ok(ServiceState::NotInstalled) | Err(ServiceControlError::NotFound) => return Ok(()),
        Ok(ServiceState::Stopped) => {}
        Ok(ServiceState::StopPending) => wait_for_windivert_stopped(driver, timeout)?,
        Ok(_) => {
            if let Err(error) = driver.stop() {
                // Reconcile a lost race with one query, exactly like the
                // product service controller: only a confirmed stop may be
                // treated as success.
                if !matches!(
                    driver.query(),
                    Ok(ServiceState::Stopped | ServiceState::NotInstalled)
                        | Err(ServiceControlError::NotFound)
                ) {
                    return Err(error);
                }
            }
            wait_for_windivert_stopped(driver, timeout)?;
        }
        Err(error) => return Err(error),
    }
    match driver.delete() {
        Ok(()) | Err(ServiceControlError::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Polls the driver service until it reports `Stopped` or is gone.
fn wait_for_windivert_stopped(
    driver: &dyn WindivertDriver,
    timeout: Duration,
) -> Result<(), ServiceControlError> {
    let started = Instant::now();
    loop {
        let actual = match driver.query() {
            Ok(state) => state,
            Err(ServiceControlError::NotFound) => ServiceState::NotInstalled,
            Err(error) => return Err(error),
        };
        if matches!(actual, ServiceState::Stopped | ServiceState::NotInstalled) {
            return Ok(());
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(ServiceControlError::StopTimeout(actual));
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
    }
}

/// Polls SCM until the service object deleted above is gone.
///
/// `DeleteService` marks the object for deletion; the SCM removes it once the
/// last handle to it closes, which can happen a moment after the stop. Files
/// must not be removed while the object is still visible: a following install
/// would report `AlreadyInstalled` for a service whose binary is already gone.
fn wait_for_service_deleted(scm: &dyn Scm, timeout: Duration) -> Result<(), ServiceControlError> {
    let started = Instant::now();
    loop {
        match scm.query() {
            Ok(ServiceState::NotInstalled) | Err(ServiceControlError::NotFound) => return Ok(()),
            // A marked-for-deletion object is still registered until its last
            // handle closes; files must not be removed while it is visible.
            Ok(_) | Err(ServiceControlError::MarkedForDeletion) => {}
            Err(error) => return Err(error),
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(ServiceControlError::DeleteTimeout);
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
    }
}

/// Returns true when a driver `ImagePath` names exactly
/// `install_root\WinDivert64.sys`.
///
/// Accepted spellings are the ones the WinDivert loader writes or the
/// registry can store for the same file: an optional pair of surrounding
/// quotes, the NT prefixes `\??\`, `\\??\`, `\DosDevices\` and
/// `\\?\`, forward slashes, any case and environment variables such as
/// `%SystemRoot%`, resolved through `environment`. A relative path,
/// trailing arguments, an unknown or unclosed variable and a different file
/// never match, so the caller fails closed.
#[must_use]
pub fn windivert_driver_matches_install(
    image_path: &str,
    install_root: &Path,
    environment: impl Fn(&str) -> Option<String>,
) -> bool {
    let Some(observed) = normalize_windivert_image_path(image_path, environment) else {
        return false;
    };
    let expected =
        normalize_windivert_separators(&install_root.join(WINDIVERT_SYS_FILE).to_string_lossy());
    observed.eq_ignore_ascii_case(&expected)
}

/// Turns one registered `ImagePath` spelling into a plain local path.
///
/// Returns `None` for anything that cannot be compared exactly: a relative
/// or non-drive path, an unknown or unclosed environment variable, or a
/// value that is only whitespace.
fn normalize_windivert_image_path(
    image_path: &str,
    environment: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let mut current = image_path.trim();
    if current.len() >= 2 && current.starts_with('"') && current.ends_with('"') {
        current = &current[1..current.len() - 1];
    }
    let mut current = current.trim();
    loop {
        let stripped = [r"\\??\", r"\??\", r"\\?\", r"\DosDevices\"]
            .iter()
            .find_map(|prefix| current.strip_prefix(prefix));
        match stripped {
            Some(rest) => current = rest,
            None => break,
        }
    }
    let expanded = expand_windivert_environment(current.trim(), environment)?;
    let current = expanded.trim();
    let bytes = current.as_bytes();
    // A drive-letter path is required: a relative, NT-only or UNC value
    // cannot name the local install-root file this installer registered.
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return None;
    }
    Some(normalize_windivert_separators(current))
}

/// Expands every `%NAME%` through `environment`.
///
/// An unknown variable or an unclosed percent sign returns `None` instead of
/// leaving the raw text in place, so an unexpanded spelling can never match.
fn expand_windivert_environment(
    value: &str,
    environment: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let mut expanded = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('%') {
        expanded.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        let end = after.find('%')?;
        let name = &after[..end];
        if name.is_empty() {
            return None;
        }
        expanded.push_str(&environment(name)?);
        rest = &after[end + 1..];
    }
    expanded.push_str(rest);
    Some(expanded)
}

fn normalize_windivert_separators(value: &str) -> String {
    value.replace('/', "\\")
}

/// Platform operations the installer needs.
///
/// Tests implement this trait with an in-memory fake; the Windows
/// implementation is [crate::installer_windows::WindowsInstallerHost].
pub trait InstallerHost: Send + Sync {
    /// SCM backend used for elevation, duplicate checks and registration.
    fn scm(&self) -> &dyn Scm;
    /// SID of the interactive user who owns the named pipe.
    fn current_user_sid(&self) -> Result<String, ServiceControlError>;
    /// Creates the install root with its restrictive ACL.
    fn prepare_install_root(&self, path: &Path) -> Result<(), ServiceControlError>;
    /// Creates the data root with its restrictive ACL.
    fn prepare_data_root(&self, path: &Path) -> Result<(), ServiceControlError>;
    /// Writes `owner.sid` with a protected DACL and an installer-owned owner.
    ///
    /// The implementation must read the file back through
    /// [crate::owner_file::read_owner_sid] with
    /// [crate::owner_file::OwnerFilePolicy::default] and fail closed when the
    /// value differs or cannot be verified.
    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError>;
    /// Registers the fixed AdaptiveDPI Event Log source for this install.
    ///
    /// `install_id` is stored in the source as the install marker; the
    /// message file is `install_root` joined with the service binary name.
    /// A new key is created, and a leftover key is adopted only when its
    /// message file already names this install's binary. Any other existing
    /// source is refused, never modified.
    fn register_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError>;
    /// Removes the AdaptiveDPI Event Log source only when its message file
    /// names this install's service binary; a present marker is required but
    /// may come from an earlier install of the same root.
    fn unregister_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError>;
    /// Detaches the WinDivert kernel driver before any installed file is
    /// removed.
    ///
    /// The installer calls this after the product service registration is
    /// gone and before the Event Log source and the payload files are
    /// touched, so a loaded driver can release `WinDivert64.sys` first. An
    /// implementation must stop and delete the `WinDivert` service only when
    /// its registered `ImagePath` is exactly
    /// `install_root\WinDivert64.sys`; see
    /// [detach_owned_windivert_driver]. The default does nothing, so a host
    /// without a driver is unaffected, and any error aborts before a file is
    /// deleted.
    fn detach_windivert_driver(&self, _install_root: &Path) -> Result<(), ServiceControlError> {
        Ok(())
    }
    /// Verifies an optional host-specific package into protected temporary
    /// staging before any final root or service write.
    fn prepare_windivert(&self, _staging_parent: &Path) -> Result<(), ServiceControlError> {
        Ok(())
    }
    /// Installs an optional host-specific payload into the existing roots.
    ///
    /// The default leaves the roots untouched. An implementation must verify
    /// its package before the first write and must itself roll back any files
    /// created by a failed call.
    fn install_windivert(
        &self,
        _install_root: &Path,
        _data_root: &Path,
    ) -> Result<(), ServiceControlError> {
        Ok(())
    }
    /// Reaps known stale payload staging directories before preflight.
    ///
    /// The installer calls this first so a crash before `install.json` cannot
    /// block the next install or uninstall. The default does nothing. An
    /// implementation must never delete unknown contents.
    fn reap_stale_staging(
        &self,
        _data_root: &Path,
        _staging_parent: &Path,
    ) -> Result<(), ServiceControlError> {
        Ok(())
    }
    /// Builds the optional payload removal plan without deleting anything.
    ///
    /// The installer calls this before stopping the service or deleting the
    /// Event Log source, so a corrupt payload record stays retryable.
    fn preflight_windivert(
        &self,
        _install_root: &Path,
        _data_root: &Path,
    ) -> Result<WindivertRemoval, ServiceControlError> {
        Ok(WindivertRemoval::default())
    }
    /// Removes only payload files recorded by [InstallerHost::install_windivert].
    fn uninstall_windivert(
        &self,
        _install_root: &Path,
        _data_root: &Path,
    ) -> Result<WindivertRemoval, ServiceControlError> {
        Ok(WindivertRemoval::default())
    }
    /// Install-root entries the optional payload may add.
    fn install_root_extra_entries(&self) -> &'static [&'static str] {
        &[]
    }
    /// Data-root entries the optional payload may add.
    fn data_root_extra_entries(&self) -> &'static [&'static str] {
        &[]
    }
}

/// Installer orchestrator over an [InstallerHost].
pub struct Installer<'a> {
    host: &'a dyn InstallerHost,
}

impl<'a> Installer<'a> {
    /// Creates an installer for the given host.
    #[must_use]
    pub const fn new(host: &'a dyn InstallerHost) -> Self {
        Self { host }
    }

    /// Installs the service binary, configuration and Event Log source, then
    /// registers the service without starting it.
    ///
    /// # Errors
    ///
    /// - [ServiceControlError::AdminRequired] before any mutation when the
    ///   process is not elevated.
    /// - [ServiceControlError::Io] for missing or non-regular source files
    ///   and for pre-existing roots.
    /// - [ServiceControlError::InvalidConfig] when the bundle does not load
    ///   or validate.
    /// - [ServiceControlError::AlreadyInstalled] when the service exists.
    /// - Any host, SCM or I/O error; artifacts created by this attempt are
    ///   rolled back and the original error is returned.
    pub fn install(&self, options: &InstallOptions) -> Result<InstallReport, ServiceControlError> {
        self.ensure_admin()?;
        self.host
            .reap_stale_staging(&options.data_root(), &options.program_data_dir)?;
        validate_source(options)?;
        self.ensure_not_installed()?;
        self.host.prepare_windivert(&options.program_data_dir)?;

        let install_root = options.install_root();
        let data_root = options.data_root();
        if install_root == data_root {
            return Err(ServiceControlError::InvalidConfig(
                "install root and data root are the same directory".to_owned(),
            ));
        }
        ensure_absent(&install_root, "install root")?;
        ensure_absent(&data_root, "data root")?;

        let user_sid = validated_owner_sid(&self.host.current_user_sid()?)?;
        let install_id = new_install_id();

        let mut created = CreatedArtifacts::default();
        match self.install_artifacts(
            options,
            &install_root,
            &data_root,
            &user_sid,
            &install_id,
            &mut created,
        ) {
            Ok(service_state) => Ok(InstallReport {
                install_root,
                data_root,
                service_state,
            }),
            Err(error) => {
                self.rollback(&mut created);
                Err(error)
            }
        }
    }

    /// Stops and removes the service, detaches the owned driver, then removes
    /// only the files this installer recorded.
    ///
    /// The install record must match the expected schema, service name,
    /// install id and exact paths. A stop or driver-detach failure leaves
    /// every file in place.
    ///
    /// Ordering is fixed: stop and delete the product service, detach the
    /// WinDivert driver only when its registered image path is this install's
    /// `WinDivert64.sys`, unregister the Event Log source, remove the payload
    /// files and finally the product files. A fully absent install (both roots
    /// gone and no `install.json`) is already uninstalled and returns an
    /// empty report, so a second run succeeds; a root that still exists
    /// without a valid record keeps failing closed.
    ///
    /// The record itself is removed after the log and install-root cleanup and
    /// immediately before the data root, so a partial cleanup stays retryable.
    ///
    /// # Errors
    ///
    /// - [ServiceControlError::AdminRequired] before any mutation.
    /// - [ServiceControlError::UninstallFromInstallRoot] before any mutation
    ///   when this process itself runs from the install root: Windows cannot
    ///   delete a running image, and a retry from outside must find the state
    ///   untouched.
    /// - [ServiceControlError::InstallRecord] for a missing, malformed or
    ///   mismatched record while a root still exists, or for an expected file
    ///   that is not a regular file.
    /// - [ServiceControlError::StopTimeout] or another SCM error while
    ///   stopping the product service or the owned driver; nothing is deleted
    ///   then.
    pub fn uninstall(
        &self,
        options: &InstallOptions,
    ) -> Result<UninstallReport, ServiceControlError> {
        self.ensure_admin()?;
        let install_root = options.install_root();
        let data_root = options.data_root();
        // Windows refuses to delete a running image. Stopping the service and
        // removing the roots first would leave the machine half-uninstalled
        // and every retry from this path failing, so refuse before any change
        // while the operator can still run the copied CLI from elsewhere.
        let running_image = std::env::current_exe().ok();
        ensure_uninstall_not_from_install_root(&install_root, running_image.as_deref())?;
        self.host
            .reap_stale_staging(&data_root, &options.program_data_dir)?;
        if path_is_absent(&install_root)?
            && path_is_absent(&data_root)?
            && path_is_absent(&data_root.join(INSTALL_RECORD_FILE))?
        {
            // A fully absent install is the successful end state. Repeating
            // the command must not demand a record this uninstall removed;
            // any root that still exists is handled by the strict path below.
            //
            // A service entry that survived an earlier delete is still this
            // install's artifact. Leaving it makes every later install fail
            // with `already_installed`, so it is removed here as well; the
            // driver is left alone because its ownership record is gone.
            match self.host.scm().query() {
                Ok(ServiceState::NotInstalled) => {}
                Ok(state) => {
                    if state != ServiceState::Stopped {
                        ServiceControl::new(self.host.scm()).stop(SERVICE_WAIT_TIMEOUT)?;
                    }
                    match self.host.scm().delete() {
                        // Another uninstall may have won the race; the entry is
                        // gone or already going away, which is the end state.
                        Err(
                            ServiceControlError::NotFound | ServiceControlError::MarkedForDeletion,
                        ) => {}
                        other => other?,
                    }
                    wait_for_service_deleted(self.host.scm(), SERVICE_WAIT_TIMEOUT)?;
                }
                // A missing entry is the desired end state.
                Err(ServiceControlError::NotFound) => {}
                // A marked-for-deletion entry is already gone for the SCM and
                // disappears once its handles close; nothing can be deleted.
                Err(ServiceControlError::MarkedForDeletion) => {}
                // Any other query failure may hide a stuck entry. Deleting it
                // is still worth one attempt, but a refused delete is reported:
                // leaving it behind would make the next install fail.
                Err(_query_error) => match self.host.scm().delete() {
                    Ok(()) => {
                        wait_for_service_deleted(self.host.scm(), SERVICE_WAIT_TIMEOUT)?;
                    }
                    Err(ServiceControlError::NotFound | ServiceControlError::MarkedForDeletion) => {
                    }
                    Err(delete_error) => return Err(delete_error),
                },
            }
            return Ok(UninstallReport {
                install_root,
                data_root,
                preserved_files: Vec::new(),
            });
        }
        // A live updater owns this root. Deleting its payload and lock under it
        // would let two writers replace the installation at once, so a live
        // lock refuses; a stale one is replaced by our own exclusive claim,
        // which keeps a new updater out for the rest of the removal. An absent
        // install returned above and never reaches this.
        let update_lock = claim_install_root_for_uninstall(&install_root)?;
        let record = read_install_record(&data_root.join(INSTALL_RECORD_FILE))?;
        record.validate(options)?;
        verify_data_root_removable(&data_root, self.host.data_root_extra_entries())?;
        let windivert_plan = self.host.preflight_windivert(&install_root, &data_root)?;
        verify_install_root_removable(
            &install_root,
            self.host.install_root_extra_entries(),
            &windivert_plan.preserved,
        )?;

        let installed = match self.host.scm().query() {
            Ok(state) => Some(state),
            Err(ServiceControlError::NotFound) => None,
            // A concurrent uninstall already marked the object for deletion:
            // it disappears once its handles close, so wait that window out
            // instead of failing this uninstall with a race.
            Err(ServiceControlError::MarkedForDeletion) => {
                wait_for_service_deleted(self.host.scm(), SERVICE_WAIT_TIMEOUT)?;
                None
            }
            Err(error) => return Err(error),
        };
        if let Some(state) = installed {
            if state != ServiceState::Stopped {
                ServiceControl::new(self.host.scm()).stop(SERVICE_WAIT_TIMEOUT)?;
            }
            match self.host.scm().delete() {
                // The strict path can race a concurrent uninstall that already
                // deleted the entry; the object going away is success.
                Err(ServiceControlError::NotFound | ServiceControlError::MarkedForDeletion) => {}
                other => other?,
            }
            wait_for_service_deleted(self.host.scm(), SERVICE_WAIT_TIMEOUT)?;
        }

        // The driver must be unloaded before WinDivert64.sys is deleted; the
        // host detaches it only when the registered image path proves it is
        // this install's copy. A failure here aborts before any file below.
        self.host.detach_windivert_driver(&install_root)?;

        self.host
            .unregister_event_log(&install_root, &record.install_id)?;
        let windivert = self.host.uninstall_windivert(&install_root, &data_root)?;
        verify_install_root_removable(
            &install_root,
            self.host.install_root_extra_entries(),
            &windivert.preserved,
        )?;
        // The apply step is authoritative: a file may appear or disappear
        // between preflight and apply, and only the actual report decides
        // whether the ownership records must survive.
        let preserved_files = windivert.preserved.clone();

        remove_owned_file(&install_root.join(SERVICE_BINARY_FILE))?;
        for name in UPDATE_PAYLOAD_FILES {
            // A fresh install has only the service binary in the root; the
            // rest appear after an update and must not survive removal.
            if name != SERVICE_BINARY_FILE {
                remove_owned_file(&install_root.join(name))?;
            }
        }
        // The updater may leave its state, lock, rollback backup, staging
        // directory and atomic temporaries in the install root. They are
        // product artifacts, and an interrupted update must not turn them
        // into a permanent uninstall blocker. The lock itself stays claimed
        // until every other artifact is gone, then is dropped right before
        // deleting the install root.
        remove_owned_file(&install_root.join(UPDATE_STATE_FILE))?;
        let mut install_owned: Vec<String> = vec![SERVICE_BINARY_FILE.to_owned()];
        install_owned.extend(
            self.host
                .install_root_extra_entries()
                .iter()
                .map(|name| (*name).to_owned()),
        );
        install_owned.extend(UPDATE_PAYLOAD_FILES.map(str::to_owned));
        install_owned.extend(
            [
                UPDATE_STATE_FILE,
                UPDATE_LOCK_FILE,
                UPDATE_BACKUP_DIR,
                UPDATE_STAGING_DIR,
            ]
            .map(str::to_owned),
        );
        remove_owned_temporaries(&install_root, &install_owned, &preserved_files)?;
        remove_owned_tree(&install_root.join(UPDATE_BACKUP_DIR))?;
        remove_owned_tree(&install_root.join(UPDATE_STAGING_DIR))?;
        for name in data_root_files_without_record() {
            remove_owned_file(&data_root.join(&name))?;
        }
        // A crash between create_new and rename leaves an atomic-write
        // temporary behind. It is product garbage, not foreign data, and
        // leaving it would block every later uninstall at verification.
        // The sweep mirrors the verification list exactly: base files, the log
        // directory and the optional payload extras. A name accepted there but
        // skipped here leaves the data root non-empty and fails the uninstall
        // with DirectoryNotEmpty.
        let mut owned: Vec<String> = data_root_files();
        owned.push(LOG_DIRECTORY.to_owned());
        owned.extend(
            self.host
                .data_root_extra_entries()
                .iter()
                .map(|name| (*name).to_owned()),
        );
        remove_owned_temporaries(&data_root, &owned, &[])?;
        let logs = data_root.join(LOG_DIRECTORY);
        let log_names = log_file_names();
        for name in &log_names {
            remove_owned_file(&logs.join(name))?;
        }
        remove_owned_temporaries(&logs, &log_names, &[])?;
        remove_owned_directory(&logs)?;
        // Release and remove the lock before removing the install root so our
        // own exclusive handle never blocks directory deletion.
        drop(update_lock);
        remove_owned_file(&install_root.join(UPDATE_LOCK_FILE))?;
        // A preserved foreign payload file keeps the install root alive; the
        // report names it so the operator can inspect it. An empty preserved
        // list means every entry this install recorded is gone.
        if preserved_files.is_empty() {
            remove_owned_directory(&install_root)?;
        }
        // The record stays until every other artifact is gone, so a failure in
        // the log or install-root cleanup leaves a retryable uninstall behind.
        // Preserved foreign files also keep the record: it is the ownership
        // evidence a later elevated retry needs.
        if windivert.preserved.is_empty() {
            // Keep the bytes: if removing the parent directory fails after
            // the record is gone, the uninstaller must stay retryable.
            let record_path = data_root.join(INSTALL_RECORD_FILE);
            let record_bytes = match fs::read(&record_path) {
                Ok(bytes) => Some(bytes),
                // A concurrent uninstall may have removed it already; the
                // directory check below still decides the outcome.
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(ServiceControlError::Io(format!(
                        "{} cannot be read: {error}",
                        record_path.display()
                    )))
                }
            };
            remove_owned_file(&record_path)?;
            if let Err(error) = remove_owned_directory(&data_root) {
                let restored = match record_bytes {
                    Some(bytes) => restore_record(&record_path, &bytes),
                    None => Ok(()),
                };
                if let Err(restore) = restored {
                    return Err(ServiceControlError::Io(format!(
                        "{} cannot be removed: {error}; the install record could not be restored: {restore}",
                        data_root.display()
                    )));
                }
                return Err(error);
            }
        }

        Ok(UninstallReport {
            install_root,
            data_root,
            preserved_files,
        })
    }

    fn ensure_admin(&self) -> Result<(), ServiceControlError> {
        if self.host.scm().is_elevated()? {
            Ok(())
        } else {
            Err(ServiceControlError::AdminRequired)
        }
    }

    fn ensure_not_installed(&self) -> Result<(), ServiceControlError> {
        match self.host.scm().query() {
            Ok(_) => Err(ServiceControlError::AlreadyInstalled),
            Err(ServiceControlError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn install_artifacts(
        &self,
        options: &InstallOptions,
        install_root: &Path,
        data_root: &Path,
        user_sid: &str,
        install_id: &str,
        created: &mut CreatedArtifacts,
    ) -> Result<ServiceState, ServiceControlError> {
        self.host.prepare_install_root(install_root)?;
        created.install_root = Some(install_root.to_path_buf());
        self.host.prepare_data_root(data_root)?;
        created.data_root = Some(data_root.to_path_buf());

        let binary = install_root.join(SERVICE_BINARY_FILE);
        copy_file_new(&options.source_dir.join(SERVICE_BINARY_FILE), &binary)?;
        created.install_files.push(binary.clone());

        for name in CONFIG_FILES {
            let destination = data_root.join(name);
            copy_file_new(&options.source_dir.join(name), &destination)?;
            created.data_files.push(destination);
        }

        // Validate the files that actually landed in the data root: the
        // source can change between validation and copy, and only the copied
        // bundle is installed.
        let installed = ConfigBundle::load(data_root)
            .map_err(|error| ServiceControlError::InvalidConfig(error.to_string()))?;
        validate_bundle(&installed)
            .map_err(|error| ServiceControlError::InvalidConfig(error.to_string()))?;

        let owner_sid = data_root.join(OWNER_SID_FILE);
        self.host.write_owner_sid(&owner_sid, user_sid)?;
        created.data_files.push(owner_sid);

        // The optional payload proves its own package before writing and rolls
        // back its own partial files; only a success is recorded here so a
        // later failure removes it through the host.
        self.host.install_windivert(install_root, data_root)?;
        created.windivert = true;

        // Record the attempt before the call: a partially registered source
        // (for example, the key exists but a value write failed) must still be
        // cleaned up by rollback.
        created.event_log = Some((install_root.to_path_buf(), install_id.to_owned()));
        self.host.register_event_log(install_root, install_id)?;

        self.host.scm().create(&binary)?;
        created.service = true;

        let service_state = match self.host.scm().query() {
            Ok(state) => state,
            Err(ServiceControlError::NotFound) => {
                return Err(ServiceControlError::Scm(
                    "the service registration disappeared after create".to_owned(),
                ))
            }
            Err(error) => return Err(error),
        };

        let record = InstallRecord {
            schema_version: INSTALL_RECORD_SCHEMA_VERSION,
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
            service_name: SERVICE_NAME.to_owned(),
            install_id: install_id.to_owned(),
            install_root: install_root.to_path_buf(),
            data_root: data_root.to_path_buf(),
        };
        let record_path = data_root.join(INSTALL_RECORD_FILE);
        match write_install_record_owned(&record_path, &record) {
            Ok(()) => {
                created.record = Some(RecordOwnership {
                    path: record_path,
                    published: true,
                    temporary_created: true,
                });
            }
            Err(failure) => {
                // Roll back only the paths this attempt actually created; a
                // foreign install.json or install.json.tmp stays untouched.
                created.record = Some(failure.ownership);
                return Err(failure.error);
            }
        }

        Ok(service_state)
    }

    /// Best-effort cleanup of a failed install: only artifacts recorded by
    /// this attempt are touched, and cleanup errors never mask the original
    /// failure.
    fn rollback(&self, created: &mut CreatedArtifacts) {
        if created.service {
            created.service = false;
            let _ = self.host.scm().delete();
        }
        if let Some((install_root, install_id)) = created.event_log.take() {
            let _ = self.host.unregister_event_log(&install_root, &install_id);
        }
        if created.windivert {
            created.windivert = false;
            if let (Some(install_root), Some(data_root)) =
                (created.install_root.as_ref(), created.data_root.as_ref())
            {
                let _ = self.host.uninstall_windivert(install_root, data_root);
            }
        }
        while let Some(path) = created.data_files.pop() {
            let _ = remove_owned_file(&path);
        }
        while let Some(path) = created.install_files.pop() {
            let _ = remove_owned_file(&path);
        }
        // The record lives inside the data root, so it has to go before the
        // directory; keep its bytes and put them back if that removal fails,
        // otherwise the retry loses its ownership evidence.
        // A record this attempt never published belongs to someone else; do
        // not read or restore it. Only our own published record is evidence a
        // retry may need.
        let record_bytes = created
            .record
            .as_ref()
            .filter(|record| record.published)
            .and_then(|record| fs::read(&record.path).ok());
        if let Some(record) = created.record.take() {
            remove_owned_record_files(&record);
        }
        if let Some(root) = created.data_root.take() {
            if remove_owned_directory(&root).is_err() {
                if let Some(bytes) = record_bytes {
                    let _ = restore_record(&root.join(INSTALL_RECORD_FILE), &bytes);
                }
            }
        }
        if let Some(root) = created.install_root.take() {
            let _ = remove_owned_directory(&root);
        }
    }
}

#[derive(Default)]
struct CreatedArtifacts {
    install_root: Option<PathBuf>,
    data_root: Option<PathBuf>,
    install_files: Vec<PathBuf>,
    data_files: Vec<PathBuf>,
    event_log: Option<(PathBuf, String)>,
    service: bool,
    windivert: bool,
    record: Option<RecordOwnership>,
}

/// Reads and parses `install.json`.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the file is missing,
/// is not a regular file, is too large or does not parse.
pub fn read_install_record(path: &Path) -> Result<InstallRecord, ServiceControlError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    if is_reparse(&metadata) || !metadata.is_file() {
        return Err(record_error(format!(
            "{} must be a regular file without reparse points",
            path.display()
        )));
    }
    if metadata.len() > INSTALL_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {INSTALL_RECORD_MAX_BYTES} bytes",
            path.display()
        )));
    }
    let bytes = fs::read(path)
        .map_err(|error| record_error(format!("{} cannot be read: {error}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|error| {
        record_error(format!(
            "{} is not a valid install record: {error}",
            path.display()
        ))
    })
}

/// Recorded version and the authority behind it. This is not a running-image check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallationVersion {
    /// Validated installer record in ProgramData.
    Managed([u32; 3]),
    /// Previous updater format used when no managed record exists.
    Legacy([u32; 3]),
}

/// An unreadable legacy record or an installation that needs explicit recovery.
#[derive(Debug)]
pub enum InstallationVersionError {
    /// The legacy record could not be read as a supported updater state.
    InvalidLegacy(String),
    /// The managed record is invalid or disagrees with its legacy mirror.
    RecoveryRequired(String),
}

/// Reads the managed record as authority, with a read-only legacy fallback.
///
/// A legacy mirror may be absent, but if present alongside the managed record
/// it must agree. Neither record is overwritten while resolving a conflict.
///
/// # Errors
/// Returns an error when a record cannot be validated or the records disagree.
pub fn read_installation_version(
    root: &Path,
    data_root: Option<&Path>,
) -> Result<Option<InstallationVersion>, InstallationVersionError> {
    use InstallationVersionError::{InvalidLegacy, RecoveryRequired};

    let legacy_path = root.join(INSTALL_RECORD_FILE);
    let legacy = record_present(&legacy_path)
        .and_then(|present| {
            present
                .then(|| read_legacy_version(&legacy_path))
                .transpose()
        })
        .map_err(|detail| {
            InvalidLegacy(format!(
                "{} is not a valid install state: {detail}",
                legacy_path.display()
            ))
        })?;
    let Some(data_root) = data_root else {
        return Ok(legacy.map(InstallationVersion::Legacy));
    };
    let managed_path = data_root.join(INSTALL_RECORD_FILE);
    let recovery = |detail| RecoveryRequired(format!("{}: {detail}", managed_path.display()));
    if !record_present(&managed_path).map_err(&recovery)? {
        return Ok(legacy.map(InstallationVersion::Legacy));
    }
    let managed =
        read_install_record(&managed_path).map_err(|error| recovery(error.to_string()))?;
    let options = InstallOptions {
        source_dir: PathBuf::new(),
        program_files_dir: root.parent().unwrap_or(Path::new("")).to_path_buf(),
        program_data_dir: data_root.parent().unwrap_or(Path::new("")).to_path_buf(),
    };
    managed
        .validate(&options)
        .map_err(|error| recovery(error.to_string()))?;
    if managed.install_root != root || managed.data_root != data_root {
        return Err(recovery(
            "record identifies a different installation".to_owned(),
        ));
    }
    let version = parse_installation_version(&managed.product_version)
        .ok_or_else(|| recovery("invalid product version".to_owned()))?;
    if legacy.is_some_and(|legacy| legacy != version) {
        return Err(recovery(format!(
            "conflicting installed versions; keep both records and verify the installed service before repairing {}",
            legacy_path.display()
        )));
    }
    Ok(Some(InstallationVersion::Managed(version)))
}

fn record_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || is_reparse(&metadata) => {
            Err("expected a regular file without reparse points".to_owned())
        }
        Ok(metadata) if metadata.len() > INSTALL_RECORD_MAX_BYTES => {
            Err(format!("record exceeds {INSTALL_RECORD_MAX_BYTES} bytes"))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn read_legacy_version(path: &Path) -> Result<[u32; 3], String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyRecord {
        version: String,
        channel: String,
    }

    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let record: LegacyRecord = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if record.channel != "stable" {
        return Err("unsupported release channel".to_owned());
    }
    parse_installation_version(&record.version).ok_or_else(|| "invalid product version".to_owned())
}

fn parse_installation_version(text: &str) -> Option<[u32; 3]> {
    let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
    let mut parts = text.split('.');
    let mut version = [0; 3];
    for component in &mut version {
        let part = parts.next()?;
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *component = part.parse().ok()?;
    }
    parts.next().is_none().then_some(version)
}

/// Path of the temporary file used to publish `install.json`.
///
/// The name is deterministic so rollback can remove a temporary file that this
/// attempt created when publication itself failed.
#[must_use]
pub fn install_record_temporary_path(path: &Path) -> PathBuf {
    path.with_file_name(format!("{INSTALL_RECORD_FILE}.tmp"))
}

/// Which record paths the current install attempt actually owns.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordOwnership {
    path: PathBuf,
    published: bool,
    temporary_created: bool,
}

#[derive(Debug)]
struct RecordWriteFailure {
    error: ServiceControlError,
    ownership: RecordOwnership,
}

impl RecordOwnership {
    fn none(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            published: false,
            temporary_created: false,
        }
    }
}

/// Writes `install.json` atomically and never overwrites an existing file.
///
/// The record is written to `install.json.tmp`, flushed and published with a
/// hard link. A hard link fails when the destination exists, unlike
/// `std::fs::rename` which replaces it on Windows. If the temporary file
/// cannot be removed after publishing, the published record is removed again
/// and the call fails: a success result must never leave an
/// `install.json.tmp` behind, because that entry would break the uninstall
/// inventory.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when serialization, the temporary write,
/// the publication or the temporary cleanup fails.
pub fn write_install_record(
    path: &Path,
    record: &InstallRecord,
) -> Result<(), ServiceControlError> {
    write_install_record_owned(path, record).map_err(|failure| failure.error)
}

/// Updates `product_version` in an existing `install.json` atomically while
/// preserving all other recorded fields (`install_id`, roots, `service_name`).
///
/// Returns `Ok(false)` when `path` does not exist or already records
/// `product_version`.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when reading, serializing, writing, or
/// replacing the record fails.
pub fn update_install_record_version(
    path: &Path,
    product_version: &str,
) -> Result<bool, ServiceControlError> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut record = read_install_record(path)?;
    if record.product_version == product_version {
        return Ok(false);
    }
    record.product_version = product_version.to_owned();
    let bytes = serde_json::to_vec_pretty(&record).map_err(|error| {
        ServiceControlError::Io(format!("install record cannot be serialized: {error}"))
    })?;
    let temporary = path.with_file_name(format!("{INSTALL_RECORD_FILE}.reinstall.tmp"));
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| {
            ServiceControlError::Io(format!(
                "cannot create temporary install record {}: {error}",
                temporary.display()
            ))
        })?;
    if let Err(error) = std::io::Write::write_all(&mut file, &bytes).and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(ServiceControlError::Io(format!(
            "cannot write temporary install record {}: {error}",
            temporary.display()
        )));
    }
    drop(file);
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(ServiceControlError::Io(format!(
            "cannot update install record {}: {error}",
            path.display()
        )));
    }
    Ok(true)
}

/// [write_install_record] that also reports which paths this attempt created.
///
/// The installer records that ownership for rollback; a foreign
/// `install.json` or `install.json.tmp` is never claimed and therefore never
/// deleted.
fn write_install_record_owned(
    path: &Path,
    record: &InstallRecord,
) -> Result<(), RecordWriteFailure> {
    let bytes = serde_json::to_vec_pretty(record).map_err(|error| RecordWriteFailure {
        error: ServiceControlError::Io(format!("install record cannot be serialized: {error}")),
        ownership: RecordOwnership::none(path),
    })?;
    let temporary = install_record_temporary_path(path);
    write_record_temporary(&temporary, &bytes).map_err(|(error, temporary_created)| {
        RecordWriteFailure {
            error,
            ownership: RecordOwnership {
                path: path.to_path_buf(),
                published: false,
                temporary_created,
            },
        }
    })?;
    publish_install_record(&temporary, path, |temporary| fs::remove_file(temporary))
}

/// Writes the temporary record and reports whether this call created it.
///
/// An existing file is never touched, so `temporary_created = false` means the
/// path belongs to someone else and must survive a failed install.
fn write_record_temporary(
    temporary: &Path,
    bytes: &[u8],
) -> Result<(), (ServiceControlError, bool)> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)
        .map_err(|error| {
            (
                ServiceControlError::Io(format!(
                    "{} cannot be created: {error}",
                    temporary.display()
                )),
                false,
            )
        })?;
    let written = io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let cleanup = fs::remove_file(temporary);
        return Err((
            ServiceControlError::Io(format!(
                "{} cannot be written: {error}{}",
                temporary.display(),
                cleanup_note(temporary, cleanup)
            )),
            true,
        ));
    }
    Ok(())
}

/// Publishes a fully written temporary record and removes the temporary.
///
/// `remove_temporary` is injectable so the cleanup-failure branches can be
/// exercised deterministically. Production passes [std::fs::remove_file].
fn publish_install_record<F>(
    temporary: &Path,
    path: &Path,
    mut remove_temporary: F,
) -> Result<(), RecordWriteFailure>
where
    F: FnMut(&Path) -> io::Result<()>,
{
    if let Err(error) = fs::hard_link(temporary, path) {
        // The destination belongs to someone else; only the temporary created
        // by this attempt may be removed.
        let cleanup = remove_temporary(temporary);
        return Err(RecordWriteFailure {
            error: ServiceControlError::Io(format!(
                "{} cannot be created without overwriting it: {error}{}",
                path.display(),
                cleanup_note(temporary, cleanup)
            )),
            ownership: RecordOwnership {
                path: path.to_path_buf(),
                published: false,
                temporary_created: true,
            },
        });
    }

    match remove_temporary(temporary) {
        Ok(()) => Ok(()),
        Err(error) => {
            // The record is published but the temporary is still there. Both
            // paths belong to this attempt now: remove the published record and
            // retry the temporary so the failure path leaves no uncertain
            // inventory behind. Any remaining path is named in the error; the
            // installer rollback retries both again.
            let record_cleanup = fs::remove_file(path);
            let temporary_retry = remove_temporary(temporary);
            let mut message = format!(
                "the temporary record {} cannot be removed: {error}",
                temporary.display()
            );
            message.push_str(&match record_cleanup {
                Ok(()) => format!("; the published record {} was removed", path.display()),
                Err(cleanup) => format!(
                    "; the published record {} cannot be removed: {cleanup}",
                    path.display()
                ),
            });
            message.push_str(&match temporary_retry {
                Ok(()) => "; the temporary file was removed on retry".to_owned(),
                Err(cleanup) => format!(
                    "; the temporary file {} still exists: {cleanup}",
                    temporary.display()
                ),
            });
            Err(RecordWriteFailure {
                error: ServiceControlError::Io(message),
                ownership: RecordOwnership {
                    path: path.to_path_buf(),
                    published: true,
                    temporary_created: true,
                },
            })
        }
    }
}

fn cleanup_note(path: &Path, cleanup: io::Result<()>) -> String {
    match cleanup {
        Ok(()) => String::new(),
        Err(error) => format!(
            "; the temporary file {} cannot be removed: {error}",
            path.display()
        ),
    }
}

/// Publishes the record bytes without replacing a file that appeared after
/// the failed removal, so a racing install is never silently overwritten.
fn restore_record(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    std::io::Write::write_all(&mut file, bytes)?;
    file.sync_all()
}

/// Removes only the record paths this attempt created during rollback.
fn remove_owned_record_files(record: &RecordOwnership) {
    if record.published {
        let _ = remove_owned_file(&record.path);
    }
    if record.temporary_created {
        let _ = remove_owned_file(&install_record_temporary_path(&record.path));
    }
}

/// Validates and canonicalizes the interactive user SID.
///
/// The SID must belong to a user account: broad and service-account SIDs are
/// rejected by [PipeAcl::new] because they cannot own the user pipe.
///
/// # Errors
///
/// Returns [ServiceControlError::InvalidConfig] for an empty, malformed or
/// broad SID.
pub fn validated_owner_sid(sid: &str) -> Result<String, ServiceControlError> {
    let trimmed = sid.trim();
    if trimmed.is_empty() {
        return Err(ServiceControlError::InvalidConfig(
            "the interactive user SID is empty".to_owned(),
        ));
    }
    let canonical = adpi_ipc::canonicalize_sid(trimmed).ok_or_else(|| {
        ServiceControlError::InvalidConfig(format!(
            "the interactive user SID {trimmed:?} is malformed"
        ))
    })?;
    if SERVICE_ACCOUNT_SIDS.contains(&canonical.as_str()) {
        return Err(ServiceControlError::InvalidConfig(format!(
            "the service account SID {canonical} cannot own the interactive user pipe"
        )));
    }
    let acl = PipeAcl::new(canonical).map_err(|error| {
        ServiceControlError::InvalidConfig(format!(
            "the interactive user SID cannot own the user pipe: {error}"
        ))
    })?;
    Ok(acl.owner_sid().to_owned())
}

fn validate_source(options: &InstallOptions) -> Result<(), ServiceControlError> {
    let source = &options.source_dir;
    let metadata = fs::symlink_metadata(source).map_err(|error| {
        ServiceControlError::Io(format!(
            "install source {} is unavailable: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_dir() || is_reparse(&metadata) {
        return Err(ServiceControlError::Io(format!(
            "install source {} must be a directory without reparse points",
            source.display()
        )));
    }
    for name in std::iter::once(SERVICE_BINARY_FILE).chain(CONFIG_FILES) {
        require_regular_file(&source.join(name))?;
    }
    let bundle = ConfigBundle::load(source)
        .map_err(|error| ServiceControlError::InvalidConfig(error.to_string()))?;
    validate_bundle(&bundle)
        .map_err(|error| ServiceControlError::InvalidConfig(error.to_string()))?;
    Ok(())
}

fn require_regular_file(path: &Path) -> Result<(), ServiceControlError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ServiceControlError::Io(format!("{} is missing: {error}", path.display()))
    })?;
    if !metadata.is_file() || is_reparse(&metadata) {
        return Err(ServiceControlError::Io(format!(
            "{} must be a regular file without reparse points",
            path.display()
        )));
    }
    Ok(())
}

/// Returns true only when the path does not exist.
///
/// Any other inspection failure is an error: an unreadable root must keep
/// failing closed instead of being treated as absent.
fn path_is_absent(path: &Path) -> Result<bool, ServiceControlError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(ServiceControlError::Io(format!(
            "{} cannot be inspected: {error}",
            path.display()
        ))),
        Ok(_) => Ok(false),
    }
}

fn ensure_absent(path: &Path, label: &str) -> Result<(), ServiceControlError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ServiceControlError::Io(format!(
            "{label} {} cannot be inspected: {error}",
            path.display()
        ))),
        Ok(_) => Err(ServiceControlError::Io(format!(
            "{label} {} already exists; refusing to overwrite it",
            path.display()
        ))),
    }
}

fn copy_file_new(source: &Path, destination: &Path) -> Result<(), ServiceControlError> {
    require_regular_file(source)?;
    let mut input = fs::File::open(source).map_err(|error| {
        ServiceControlError::Io(format!("{} cannot be opened: {error}", source.display()))
    })?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            ServiceControlError::Io(format!(
                "{} cannot be created: {error}",
                destination.display()
            ))
        })?;
    let copied = io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
    if let Err(error) = copied {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(ServiceControlError::Io(format!(
            "{} cannot be copied to {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}

fn verify_data_root_removable(
    data_root: &Path,
    data_extra: &[&str],
) -> Result<(), ServiceControlError> {
    let mut allowed: Vec<String> = data_root_files();
    allowed.push(LOG_DIRECTORY.to_owned());
    allowed.extend(data_extra.iter().map(ToString::to_string));
    let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
    verify_root_entries(data_root, &allowed, &[LOG_DIRECTORY], &[])?;

    let logs = data_root.join(LOG_DIRECTORY);
    match fs::symlink_metadata(&logs) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ServiceControlError::Io(format!(
                "{} cannot be inspected: {error}",
                logs.display()
            )))
        }
        Ok(metadata) if !metadata.is_dir() || is_reparse(&metadata) => {
            return Err(record_error(format!(
                "{} is not the log directory this install created",
                logs.display()
            )))
        }
        Ok(_) => {
            let names = log_file_names();
            let allowed: Vec<&str> = names.iter().map(String::as_str).collect();
            verify_root_entries(&logs, &allowed, &[], &[])?;
        }
    }
    Ok(())
}

/// RAII guard for the install-root `.update.lock` claimed by uninstall.
///
/// On Windows, keeps the lock file open with `share_mode(0)` so the kernel
/// releases it automatically on crash and any concurrent updater fails closed.
#[cfg(windows)]
struct UninstallUpdateLock {
    path: PathBuf,
    _file: Option<fs::File>,
}

#[cfg(windows)]
impl Drop for UninstallUpdateLock {
    fn drop(&mut self) {
        drop(self._file.take());
        let _ = fs::remove_file(&self.path);
    }
}

/// No updater runs outside Windows, so nothing can hold the lock there.
#[cfg(not(windows))]
struct UninstallUpdateLock;

/// Claims the install-root lock for the uninstall, refusing a live updater.
///
/// The updater holds `.update.lock` open with `share_mode(0)` (and records its
/// pid) for the whole maintenance/install/commit sequence. An active sharing
/// lock or a live pid refuses; a stale lock left by a crash is replaced by our
/// own exclusive claim so a new updater cannot start in the middle of removal.
#[cfg(windows)]
fn claim_install_root_for_uninstall(
    install_root: &Path,
) -> Result<UninstallUpdateLock, ServiceControlError> {
    use std::os::windows::fs::OpenOptionsExt;

    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    let path = install_root.join(UPDATE_LOCK_FILE);
    for attempt in 0..8 {
        match fs::read(&path) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let holder = text
                    .lines()
                    .find_map(|line| line.strip_prefix("pid="))
                    .and_then(|value| value.trim().parse::<u32>().ok());
                match holder {
                    // Our own claim from an earlier failed uninstall in this
                    // process is not a foreign holder.
                    Some(pid) if pid == std::process::id() => {}
                    Some(pid) if crate::pid::process_is_alive(pid) => {
                        return Err(ServiceControlError::Io(format!(
                            "{} is held by updater pid {pid}; finish or stop the update first",
                            path.display()
                        )))
                    }
                    Some(_) => {}
                    None => {
                        // The updater creates the file before it writes the
                        // pid. Wait for that write instead of deleting a lock
                        // that may be live; a lock still empty after several
                        // reads is a crash leftover and falls through.
                        if attempt + 1 < 8 {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            continue;
                        }
                    }
                }
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error)
                        if matches!(
                            error.raw_os_error(),
                            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                        ) =>
                    {
                        return Err(ServiceControlError::Io(format!(
                            "{} is held by an active updater; finish or stop the update first",
                            path.display()
                        )))
                    }
                    Err(error) => {
                        return Err(ServiceControlError::Io(format!(
                            "{} cannot be removed: {error}",
                            path.display()
                        )))
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                ) =>
            {
                return Err(ServiceControlError::Io(format!(
                    "{} is held by an active updater; finish or stop the update first",
                    path.display()
                )))
            }
            Err(error) => {
                return Err(ServiceControlError::Io(format!(
                    "{} cannot be read: {error}",
                    path.display()
                )))
            }
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
        {
            Ok(mut file) => {
                let note = format!("pid={}\n", std::process::id());
                let written = std::io::Write::write_all(&mut file, note.as_bytes())
                    .and_then(|()| file.sync_all());
                return match written {
                    Ok(()) => Ok(UninstallUpdateLock {
                        path,
                        _file: Some(file),
                    }),
                    Err(error) => {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        Err(ServiceControlError::Io(format!(
                            "{} cannot be written: {error}",
                            path.display()
                        )))
                    }
                };
            }
            // An updater won the race; loop and judge its sharing lock or pid.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                ) =>
            {
                return Err(ServiceControlError::Io(format!(
                    "{} is held by an active updater; finish or stop the update first",
                    path.display()
                )))
            }
            // No install root means nothing to protect; the absent-install
            // path above owns that case and stale staging is reaped before.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(UninstallUpdateLock { path, _file: None })
            }
            Err(error) => {
                return Err(ServiceControlError::Io(format!(
                    "{} cannot be created: {error}",
                    path.display()
                )))
            }
        }
    }
    Err(ServiceControlError::Io(format!(
        "{} keeps changing; retry the uninstall",
        path.display()
    )))
}

/// No updater runs outside Windows, so nothing can hold the lock there.
#[cfg(not(windows))]
fn claim_install_root_for_uninstall(
    _install_root: &Path,
) -> Result<UninstallUpdateLock, ServiceControlError> {
    Ok(UninstallUpdateLock)
}
/// Rejects an uninstall whose own image lives in the root it deletes.
fn ensure_uninstall_not_from_install_root(
    install_root: &Path,
    running_image: Option<&Path>,
) -> Result<(), ServiceControlError> {
    let Some(running_image) = running_image else {
        return Ok(());
    };
    // Canonicalisation only normalises case and short names. If either side
    // cannot be resolved (the image was renamed under the running process, or
    // the prefix is inaccessible), the raw paths decide; that is deliberately
    // permissive so a legitimate uninstall is never refused, at the cost of
    // not catching the self-image case on such a fallback.
    let running = fs::canonicalize(running_image).unwrap_or_else(|_| running_image.to_path_buf());
    let root = fs::canonicalize(install_root).unwrap_or_else(|_| install_root.to_path_buf());
    // The image is a file, the root a directory, so equality is unreachable in
    // practice; the guard only means "not the root itself".
    if running != root && running.starts_with(&root) {
        return Err(ServiceControlError::UninstallFromInstallRoot(format!(
            "uninstall is running from {} inside {}; run the copied adpi-cli.exe from outside it",
            running.display(),
            root.display()
        )));
    }
    Ok(())
}

fn verify_install_root_removable(
    install_root: &Path,
    install_extra: &[&str],
    preserved: &[String],
) -> Result<(), ServiceControlError> {
    let mut install_allowed: Vec<&str> = vec![SERVICE_BINARY_FILE];
    install_allowed.extend_from_slice(install_extra);
    install_allowed.extend_from_slice(&UPDATE_PAYLOAD_FILES);
    install_allowed.extend_from_slice(&[
        UPDATE_STATE_FILE,
        UPDATE_LOCK_FILE,
        UPDATE_BACKUP_DIR,
        UPDATE_STAGING_DIR,
    ]);
    install_allowed.extend(preserved.iter().map(String::as_str));
    verify_root_entries(
        install_root,
        &install_allowed,
        &[UPDATE_BACKUP_DIR, UPDATE_STAGING_DIR],
        preserved,
    )
}

/// Rejects unknown entries unless the optional payload already reported them
/// as preserved.
///
/// The data root is strict: an unrecognized entry aborts uninstall before
/// anything is deleted. The install root passes the payload's preserved list:
/// those foreign entries are known, skipped and reported, while an unknown
/// entry that no payload claimed still aborts.
/// Returns true when `name` is an owned entry or a temporary one of the
/// product's own writes may strand.
///
/// The atomic writers publish through `.<name>.<pid>.<stamp>.<seq>.tmp`, the
/// driver record through `<name>.tmp`, the owner SID through
/// `<name>.tmp-<pid>`, and log rotation keeps a backup at
/// `<name>.old.<nonce>` until the rename. Only these shapes are accepted: a
/// near miss such as `<name>.bak` stays foreign.
fn is_owned_entry(name: &str, allowed: &[&str]) -> bool {
    allowed.iter().any(|owned| {
        if name.eq_ignore_ascii_case(owned) {
            return true;
        }
        [name, name.strip_prefix('.').unwrap_or(name)]
            .into_iter()
            .any(|candidate| {
                strip_prefix_ignore_ascii_case(candidate, owned)
                    .is_some_and(|rest| is_temporary_suffix(owned, rest))
            })
    })
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if !text.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = text.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

/// Accepts only the exact shapes the product's writers leave behind.
///
/// `<name>.tmp` is the driver record publish, `<name>.tmp-<pid>` the owner
/// SID, `.<name>.<pid>.<stamp>.<seq>.tmp` the store atomic publish (the
/// updater uses the same shape without the stamp), and
/// `<name>.old.<nonce>` the log rotation backup. The numeric and nonce parts
/// are checked so that a lookalike such as `<name>.backup.2026.1.tmp` stays
/// foreign.
fn is_temporary_suffix(owned: &str, rest: &str) -> bool {
    if rest == ".tmp" {
        return true;
    }
    if let Some(pid) = rest.strip_prefix(".tmp-") {
        return is_digits(pid);
    }
    if let Some(nonce) = rest.strip_prefix(".old.") {
        // Only the audit log rotates with this backup name. Accepting it for
        // every owned base would let the sweep delete a foreign file (for
        // example `adpi-cli.exe.old.working`) that the uninstaller already
        // reported as preserved.
        return is_log_name(owned)
            && !nonce.is_empty()
            && nonce
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-');
    }
    // The self-update renames the running image aside as
    // `.<name>.<pid>.<seq>.old`; a crash keeps that name in the root.
    if let Some(body) = rest
        .strip_prefix('.')
        .and_then(|tail| tail.strip_suffix(".old"))
    {
        let parts: Vec<&str> = body.split('.').collect();
        return parts.len() == 2 && parts.iter().all(|part| is_digits(part));
    }
    let Some(body) = rest
        .strip_prefix('.')
        .and_then(|tail| tail.strip_suffix(".tmp"))
    else {
        return false;
    };
    let parts: Vec<&str> = body.split('.').collect();
    // The config store and learned writer publish with pid, stamp and
    // sequence; the updater publishes with pid and sequence only.
    matches!(parts.len(), 2 | 3) && parts.iter().all(|part| is_digits(part))
}

fn is_log_name(name: &str) -> bool {
    name == crate::audit::DEFAULT_LOG_FILE
        || name
            .strip_prefix(crate::audit::DEFAULT_LOG_FILE)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|character| character.is_ascii_digit())
}

/// Removes stranded temporaries that belong to `owned` names.
fn remove_owned_temporaries(
    root: &Path,
    owned: &[String],
    preserved: &[String],
) -> Result<(), ServiceControlError> {
    let entries = match fs::read_dir(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ServiceControlError::Io(format!(
                "{} cannot be listed: {error}",
                root.display()
            )))
        }
        Ok(entries) => entries,
    };
    let owned: Vec<&str> = owned.iter().map(String::as_str).collect();
    for entry in entries {
        let entry = entry.map_err(|error| {
            ServiceControlError::Io(format!("{} cannot be listed: {error}", root.display()))
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if owned.iter().any(|owned| name.eq_ignore_ascii_case(owned)) {
            continue;
        }
        if preserved.iter().any(|kept| kept.eq_ignore_ascii_case(name)) {
            continue;
        }
        if is_owned_entry(name, &owned) {
            remove_owned_file(&entry.path())?;
        }
    }
    Ok(())
}

fn verify_root_entries(
    root: &Path,
    allowed: &[&str],
    directories: &[&str],
    preserved: &[String],
) -> Result<(), ServiceControlError> {
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ServiceControlError::Io(format!(
                "{} cannot be inspected: {error}",
                root.display()
            )))
        }
        Ok(metadata) if !metadata.is_dir() || is_reparse(&metadata) => {
            return Err(record_error(format!(
                "{} is not the installed directory; refusing to delete through it",
                root.display()
            )))
        }
        Ok(_) => {}
    }
    let entries = fs::read_dir(root).map_err(|error| {
        ServiceControlError::Io(format!("{} cannot be listed: {error}", root.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            ServiceControlError::Io(format!("{} cannot be listed: {error}", root.display()))
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(record_error(format!(
                "{} contains an entry with a non-Unicode name",
                root.display()
            )));
        };
        if !is_owned_entry(name, allowed) {
            return Err(record_error(format!(
                "{} contains {name:?}, which this install does not own; \
a product runtime file with this name belongs in the owned-file list",
                root.display()
            )));
        }
        if preserved
            .iter()
            .any(|preserved_name| preserved_name.eq_ignore_ascii_case(name))
        {
            // A foreign entry reported by the optional payload is preserved;
            // the install root stays in place and the report names it.
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
            ServiceControlError::Io(format!(
                "{} cannot be inspected: {error}",
                entry.path().display()
            ))
        })?;
        if directories
            .iter()
            .any(|expected| expected.eq_ignore_ascii_case(name))
        {
            if !metadata.is_dir() || is_reparse(&metadata) {
                return Err(record_error(format!(
                    "{} is not the directory this install recorded",
                    entry.path().display()
                )));
            }
            continue;
        }
        if !metadata.is_file() || is_reparse(&metadata) {
            return Err(record_error(format!(
                "{} is not the regular file this install recorded; refusing to delete it",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

/// Files below the data root that belong to this product, without the install
/// record. The record is removed last during uninstall.
fn data_root_files_without_record() -> Vec<String> {
    let mut files: Vec<String> = CONFIG_FILES.iter().map(ToString::to_string).collect();
    files.push(adpi_config::DOMAINS_USER_FILE.to_owned());
    files.push(OWNER_SID_FILE.to_owned());
    files.extend(SERVICE_STATE_FILES.iter().map(ToString::to_string));
    files.extend(LEARNED_STATE_FILES.iter().map(ToString::to_string));
    files
}

/// Every file below the data root that this product may own, including the
/// install record.
fn data_root_files() -> Vec<String> {
    let mut files = data_root_files_without_record();
    files.push(INSTALL_RECORD_FILE.to_owned());
    files
}

fn remove_owned_file(path: &Path) -> Result<(), ServiceControlError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ServiceControlError::Io(format!(
            "{} cannot be inspected: {error}",
            path.display()
        ))),
        Ok(metadata) if !metadata.is_file() || is_reparse(&metadata) => Err(record_error(format!(
            "{} is not a regular file; refusing to delete it",
            path.display()
        ))),
        Ok(_) => fs::remove_file(path).map_err(|error| {
            ServiceControlError::Io(format!("{} cannot be removed: {error}", path.display()))
        }),
    }
}

fn remove_owned_directory(path: &Path) -> Result<(), ServiceControlError> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ServiceControlError::Io(format!(
            "{} cannot be removed: {error}",
            path.display()
        ))),
    }
}

/// Removes a product-owned directory tree, refusing reparse points.
fn remove_owned_tree(path: &Path) -> Result<(), ServiceControlError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ServiceControlError::Io(format!(
            "{} cannot be inspected: {error}",
            path.display()
        ))),
        Ok(metadata) if !metadata.is_dir() || is_reparse(&metadata) => Err(record_error(format!(
            "{} is not the directory this install recorded",
            path.display()
        ))),
        Ok(_) => fs::remove_dir_all(path).map_err(|error| {
            ServiceControlError::Io(format!("{} cannot be removed: {error}", path.display()))
        }),
    }
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn record_error(message: impl Into<String>) -> ServiceControlError {
    ServiceControlError::InstallRecord(message.into())
}

/// Generates the per-install Event Log ownership marker.
///
/// Nanoseconds since the epoch, the process id and a process-local counter are
/// combined so two installs on one machine never share a marker. No external
/// randomness is available or required: the marker protects against deleting a
/// key this install did not register, not against a hostile local
/// administrator.
fn new_install_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    format!(
        "{nanos:x}-{:x}-{:x}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Returns true for a marker this installer could have generated.
#[must_use]
pub fn valid_install_id(install_id: &str) -> bool {
    !install_id.is_empty()
        && install_id.len() <= MAX_INSTALL_ID_BYTES
        && install_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    #[test]
    fn managed_installation_version_checks_legacy_mirror_without_rewriting_it() {
        let directory = unique_dir("installation-version");
        let options = super::InstallOptions {
            source_dir: directory.join("source"),
            program_files_dir: directory.join("program-files"),
            program_data_dir: directory.join("program-data"),
        };
        let root = options.install_root();
        let data = options.data_root();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let legacy = root.join(super::INSTALL_RECORD_FILE);
        let managed = data.join(super::INSTALL_RECORD_FILE);
        let matching = br#"{"version":"v1.2.3","channel":"stable"}"#;
        std::fs::write(&legacy, matching).unwrap();
        assert_eq!(
            super::read_installation_version(&root, Some(&data)).unwrap(),
            Some(super::InstallationVersion::Legacy([1, 2, 3]))
        );

        let record = super::InstallRecord {
            schema_version: super::INSTALL_RECORD_SCHEMA_VERSION,
            product_version: "1.2.3".to_owned(),
            service_name: super::SERVICE_NAME.to_owned(),
            install_id: "0123456789abcdef0123456789abcdef".to_owned(),
            install_root: root.clone(),
            data_root: data.clone(),
        };
        let managed_bytes = serde_json::to_vec(&record).unwrap();
        std::fs::write(&managed, &managed_bytes).unwrap();
        for _ in 0..2 {
            assert_eq!(
                super::read_installation_version(&root, Some(&data)).unwrap(),
                Some(super::InstallationVersion::Managed([1, 2, 3]))
            );
            assert_eq!(std::fs::read(&legacy).unwrap(), matching);
        }

        let conflict = br#"{"version":"9.0.0","channel":"stable"}"#;
        std::fs::write(&legacy, conflict).unwrap();
        assert!(matches!(
            super::read_installation_version(&root, Some(&data)),
            Err(super::InstallationVersionError::RecoveryRequired(_))
        ));
        assert_eq!(std::fs::read(&managed).unwrap(), managed_bytes);
        assert_eq!(std::fs::read(&legacy).unwrap(), conflict);

        std::fs::remove_file(legacy).unwrap();
        assert_eq!(
            super::read_installation_version(&root, Some(&data)).unwrap(),
            Some(super::InstallationVersion::Managed([1, 2, 3]))
        );
        std::fs::write(&managed, b"corrupt").unwrap();
        assert!(matches!(
            super::read_installation_version(&root, Some(&data)),
            Err(super::InstallationVersionError::RecoveryRequired(_))
        ));
        std::fs::remove_file(managed).unwrap();
        assert_eq!(
            super::read_installation_version(&root, Some(&data)).unwrap(),
            None
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    use super::*;

    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn unique_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "adpi-record-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// SCM double that keeps a deleted service visible for a few queries,
    /// like the real SCM does while the marked object still has handles.
    struct LaggingScm {
        remaining: std::sync::Mutex<usize>,
        queries: std::sync::atomic::AtomicUsize,
    }

    impl LaggingScm {
        fn new(remaining: usize) -> Self {
            Self {
                remaining: std::sync::Mutex::new(remaining),
                queries: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl Scm for LaggingScm {
        fn is_elevated(&self) -> Result<bool, ServiceControlError> {
            Ok(true)
        }

        fn query(&self) -> Result<ServiceState, ServiceControlError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            let mut remaining = self.remaining.lock().expect("lag lock");
            if *remaining == 0 {
                return Err(ServiceControlError::NotFound);
            }
            *remaining -= 1;
            if *remaining == 0 {
                return Err(ServiceControlError::NotFound);
            }
            Ok(ServiceState::Stopped)
        }

        fn create(&self, _executable_path: &Path) -> Result<(), ServiceControlError> {
            Ok(())
        }

        fn start(&self) -> Result<(), ServiceControlError> {
            Ok(())
        }

        fn stop(&self) -> Result<(), ServiceControlError> {
            Ok(())
        }

        fn delete(&self) -> Result<(), ServiceControlError> {
            Ok(())
        }
    }

    #[test]
    fn wait_for_service_deleted_polls_until_scm_forgets_the_object() {
        let scm = LaggingScm::new(2);
        wait_for_service_deleted(&scm, Duration::from_secs(1))
            .expect("the object disappears after two polls");
        assert_eq!(scm.queries.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn wait_for_service_deleted_times_out_while_the_object_stays_visible() {
        let scm = LaggingScm::new(usize::MAX);
        let error = wait_for_service_deleted(&scm, Duration::from_millis(20))
            .expect_err("a stuck service object must fail closed");
        assert!(matches!(error, ServiceControlError::DeleteTimeout));
        assert!(scm.queries.load(Ordering::SeqCst) >= 1);
    }

    fn sample_record(install_root: &Path, data_root: &Path) -> InstallRecord {
        InstallRecord {
            schema_version: INSTALL_RECORD_SCHEMA_VERSION,
            product_version: "0.1.0".to_owned(),
            service_name: SERVICE_NAME.to_owned(),
            install_id: "test-install-id".to_owned(),
            install_root: install_root.to_path_buf(),
            data_root: data_root.to_path_buf(),
        }
    }

    #[test]
    fn temporary_record_cleanup_failure_is_fatal_and_retried() {
        let dir = unique_dir("cleanup-transient");
        std::fs::create_dir_all(&dir).expect("test directory is created");
        let path = dir.join(INSTALL_RECORD_FILE);
        let temporary = install_record_temporary_path(&path);
        std::fs::write(&temporary, b"record").expect("temporary record is written");

        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let failure = publish_install_record(&temporary, &path, |temporary| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated delete failure",
                ));
            }
            std::fs::remove_file(temporary)
        })
        .expect_err("a failed temporary cleanup must not return success");

        assert!(matches!(failure.error, ServiceControlError::Io(_)));
        assert!(
            failure.ownership.published && failure.ownership.temporary_created,
            "the published record and temporary belong to this attempt: {failure:?}"
        );
        assert!(!path.exists(), "the published record is rolled back");
        assert!(
            !temporary.exists(),
            "the cleanup retry removes the temporary file"
        );
        assert!(attempts.load(Ordering::SeqCst) >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn temporary_record_cleanup_failure_without_retry_reports_residue() {
        let dir = unique_dir("cleanup-permanent");
        std::fs::create_dir_all(&dir).expect("test directory is created");
        let path = dir.join(INSTALL_RECORD_FILE);
        let temporary = install_record_temporary_path(&path);
        std::fs::write(&temporary, b"record").expect("temporary record is written");

        let failure = publish_install_record(&temporary, &path, |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated delete failure",
            ))
        })
        .expect_err("a failed temporary cleanup must not return success");

        assert!(matches!(failure.error, ServiceControlError::Io(_)));
        assert!(
            !path.exists(),
            "the published record never outlives a failed cleanup"
        );
        assert!(
            temporary.exists(),
            "an undeletable temporary file is reported, not hidden"
        );
        assert!(
            failure.error.to_string().contains("install.json.tmp"),
            "the error names the temporary file: {}",
            failure.error
        );
        let _ = std::fs::remove_file(&temporary);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_foreign_record_is_preserved_when_publication_fails() {
        let dir = unique_dir("foreign-record");
        std::fs::create_dir_all(&dir).expect("test directory is created");
        let path = dir.join(INSTALL_RECORD_FILE);
        std::fs::write(&path, b"foreign record").expect("foreign record is written");
        let record = sample_record(&dir.join("install"), &dir);

        let failure = write_install_record_owned(&path, &record)
            .expect_err("a foreign install.json blocks publication");

        assert!(matches!(failure.error, ServiceControlError::Io(_)));
        assert!(
            !failure.ownership.published && failure.ownership.temporary_created,
            "only the temporary created by this attempt is owned: {failure:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("foreign record survives"),
            b"foreign record"
        );
        assert!(
            !install_record_temporary_path(&path).exists(),
            "the owned temporary file is cleaned up"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_cleanup_removes_only_owned_record_paths() {
        let dir = unique_dir("rollback-ownership");
        std::fs::create_dir_all(&dir).expect("test directory is created");
        let path = dir.join(INSTALL_RECORD_FILE);
        let temporary = install_record_temporary_path(&path);
        std::fs::write(&path, b"record").expect("published record is written");
        std::fs::write(&temporary, b"record").expect("temporary record is written");

        remove_owned_record_files(&RecordOwnership {
            path: path.clone(),
            published: true,
            temporary_created: true,
        });
        assert!(!path.exists(), "an owned published record is removed");
        assert!(!temporary.exists(), "an owned temporary is removed");

        std::fs::write(&path, b"foreign record").expect("foreign record is written");
        std::fs::write(&temporary, b"foreign temporary").expect("foreign temporary is written");
        remove_owned_record_files(&RecordOwnership {
            path: path.clone(),
            published: false,
            temporary_created: false,
        });
        assert_eq!(
            std::fs::read(&path).expect("foreign record survives"),
            b"foreign record"
        );
        assert_eq!(
            std::fs::read(&temporary).expect("foreign temporary survives"),
            b"foreign temporary"
        );

        remove_owned_record_files(&RecordOwnership {
            path: path.clone(),
            published: false,
            temporary_created: true,
        });
        assert!(
            path.exists(),
            "a foreign record is preserved when only the temporary is owned"
        );
        assert!(!temporary.exists(), "the owned temporary is removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_environment(name: &str) -> Option<String> {
        name.eq_ignore_ascii_case("SystemRoot")
            .then(|| r"C:\Windows".to_owned())
    }

    struct FakeDriver {
        image_path: Option<String>,
        state: std::sync::Mutex<ServiceState>,
        absent: bool,
        stop_changes_state: bool,
        calls: std::sync::Mutex<Vec<&'static str>>,
    }

    impl FakeDriver {
        fn new(image_path: Option<&str>, state: ServiceState) -> Self {
            Self {
                image_path: image_path.map(str::to_owned),
                state: std::sync::Mutex::new(state),
                absent: false,
                stop_changes_state: true,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().expect("call log").clone()
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().expect("call log").push(call);
        }
    }

    impl WindivertDriver for FakeDriver {
        fn image_path(&self) -> Result<Option<String>, ServiceControlError> {
            self.record("image_path");
            Ok(self.image_path.clone())
        }

        fn query(&self) -> Result<ServiceState, ServiceControlError> {
            self.record("query");
            if self.absent {
                return Err(ServiceControlError::NotFound);
            }
            Ok(*self.state.lock().expect("state lock"))
        }

        fn stop(&self) -> Result<(), ServiceControlError> {
            self.record("stop");
            if self.stop_changes_state {
                *self.state.lock().expect("state lock") = ServiceState::Stopped;
            }
            Ok(())
        }

        fn delete(&self) -> Result<(), ServiceControlError> {
            self.record("delete");
            Ok(())
        }
    }

    #[test]
    fn driver_image_path_matches_the_install_copy_in_every_registered_spelling() {
        let install_root = Path::new(r"C:\Program Files\AdaptiveDPI");
        for image in [
            r"C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r#""C:\Program Files\AdaptiveDPI\WinDivert64.sys""#,
            r"\\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\DosDevices\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\\?\C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            r#""\??\C:\Program Files\AdaptiveDPI\WinDivert64.sys""#,
            r"c:\program files\adaptivedpi\windivert64.SYS",
            "C:/Program Files/AdaptiveDPI/WinDivert64.sys",
            r"  C:\Program Files\AdaptiveDPI\WinDivert64.sys  ",
        ] {
            assert!(
                windivert_driver_matches_install(image, install_root, test_environment),
                "should match: {image}"
            );
        }

        let windows_root = Path::new(r"C:\Windows\System32\drivers");
        for image in [
            r"%SystemRoot%\System32\drivers\WinDivert64.sys",
            r"\??\%SystemRoot%\System32\drivers\WinDivert64.sys",
            r#""%SystemRoot%\System32\drivers\WinDivert64.sys""#,
        ] {
            assert!(
                windivert_driver_matches_install(image, windows_root, test_environment),
                "should match: {image}"
            );
        }
    }

    #[test]
    fn driver_image_path_refuses_foreign_or_unprovable_paths() {
        let install_root = Path::new(r"C:\Program Files\AdaptiveDPI");
        for image in [
            r"D:\tools\zapret\bin\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\payload\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\WinDivert64.sys --quiet",
            r"Program Files\AdaptiveDPI\WinDivert64.sys",
            r"\\server\share\AdaptiveDPI\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\WinDivert32.sys",
            r"C:\Program Files\AdaptiveDPI",
            r"%ProgramFiles%\AdaptiveDPI\WinDivert64.sys",
            r"%SystemRoot%\System32\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\%SystemRoot\WinDivert64.sys",
            r"C:\Program Files\AdaptiveDPI\%SystemRoot%WinDivert64.sys",
            "",
            "   ",
        ] {
            assert!(
                !windivert_driver_matches_install(image, install_root, test_environment),
                "must refuse: {image:?}"
            );
        }
    }

    #[test]
    fn owned_driver_is_stopped_waited_for_and_deleted() {
        let driver = FakeDriver::new(
            Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys"),
            ServiceState::Running,
        );
        detach_owned_windivert_driver(
            &driver,
            Path::new(r"C:\Program Files\AdaptiveDPI"),
            test_environment,
            Duration::from_secs(1),
        )
        .expect("the owned driver is detached");
        assert_eq!(
            driver.calls(),
            vec!["image_path", "query", "stop", "query", "delete"]
        );
    }

    #[test]
    fn a_foreign_driver_is_never_touched() {
        let driver = FakeDriver::new(
            Some(r"C:\Users\TestUser\Desktop\zapret\WinDivert64.sys"),
            ServiceState::Running,
        );
        detach_owned_windivert_driver(
            &driver,
            Path::new(r"C:\Program Files\AdaptiveDPI"),
            test_environment,
            Duration::from_secs(1),
        )
        .expect("a foreign driver is ignored");
        assert_eq!(driver.calls(), vec!["image_path"]);
        assert_eq!(
            *driver.state.lock().expect("state lock"),
            ServiceState::Running
        );
    }

    #[test]
    fn a_missing_driver_is_success() {
        let driver = FakeDriver::new(None, ServiceState::NotInstalled);
        detach_owned_windivert_driver(
            &driver,
            Path::new(r"C:\Program Files\AdaptiveDPI"),
            test_environment,
            Duration::from_secs(1),
        )
        .expect("a missing driver is already detached");
        assert_eq!(driver.calls(), vec!["image_path"]);
    }

    #[test]
    fn a_driver_stop_timeout_aborts_before_delete() {
        let mut driver = FakeDriver::new(
            Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys"),
            ServiceState::Running,
        );
        driver.stop_changes_state = false;
        let error = detach_owned_windivert_driver(
            &driver,
            Path::new(r"C:\Program Files\AdaptiveDPI"),
            test_environment,
            Duration::ZERO,
        )
        .expect_err("an unresponsive driver is a timeout");
        assert_eq!(
            error,
            ServiceControlError::StopTimeout(ServiceState::Running)
        );
        assert_eq!(driver.calls(), vec!["image_path", "query", "stop", "query"]);
    }

    #[test]
    fn a_preserved_file_survives_the_temporary_sweep() {
        let dir = std::env::temp_dir().join(format!("adpi-preserved-sweep-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("sweep root");
        let foreign = dir.join("adpi-cli.exe.4242.7.tmp");
        let temporary = dir.join(".adpi-cli.exe.4242.8.tmp");
        fs::write(&foreign, b"keep").expect("foreign file");
        fs::write(&temporary, b"drop").expect("temporary file");

        remove_owned_temporaries(
            &dir,
            &["adpi-cli.exe".to_owned()],
            &["adpi-cli.exe.4242.7.tmp".to_owned()],
        )
        .expect("sweep runs");

        assert!(foreign.exists(), "a preserved file must survive");
        assert!(!temporary.exists(), "an owned temporary is removed");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn uninstall_refuses_to_run_from_inside_the_install_root() {
        let root = std::env::temp_dir().join(format!("adpi-uninstall-self-{}", std::process::id()));
        fs::create_dir_all(&root).expect("self test root");
        let inside = root.join("adpi-cli.exe");
        fs::write(&inside, b"self").expect("running image");
        let error = ensure_uninstall_not_from_install_root(&root, Some(&inside))
            .expect_err("a running image inside the root is refused");
        assert!(
            matches!(error, ServiceControlError::UninstallFromInstallRoot(_)),
            "{error:?}"
        );
        let outside = std::env::temp_dir().join("adpi-cli.exe");
        ensure_uninstall_not_from_install_root(&root, Some(&outside))
            .expect("an image outside the root is allowed");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn user_domain_source_and_calibration_backups_are_owned() {
        let owned = data_root_files();
        let names: Vec<_> = owned.iter().map(String::as_str).collect();
        for name in [
            "domains.user.toml",
            ".domains.user.toml.4242.7.tmp",
            ".domains.user.toml.4242.7.old",
        ] {
            assert!(is_owned_entry(name, &names), "{name}");
        }
        for name in [
            "domains.user.toml.bak",
            "domains.user.toml.old.working",
            ".domains.user.toml.4242.old",
        ] {
            assert!(!is_owned_entry(name, &names), "{name}");
        }
        assert!(!CONFIG_FILES.contains(&adpi_config::DOMAINS_USER_FILE));
    }

    #[test]
    fn only_the_writer_temporary_shapes_are_owned() {
        let owned = [
            "active.toml",
            "owner.sid",
            "adaptivedpi.log.1",
            ".config.lock",
            "logs",
        ];
        for name in [
            "active.toml",
            "ACTIVE.TOML",
            ".active.toml.4242.1700000000.7.tmp",
            "active.toml.tmp-4242",
            "owner.sid.tmp-4242",
            "adaptivedpi.log.1.old.4242-18f2c3a1-0",
            "..config.lock.4242.1700000001.8.tmp",
            "logs.tmp",
            "active.toml.1.2.tmp",
            ".active.toml.4242.7.old",
        ] {
            assert!(is_owned_entry(name, &owned), "{name} is a writer temporary");
        }
        for name in [
            "active.toml.bak",
            "install.jsonx.tmp",
            "owner.sidx.tmp-1",
            "active.toml.backup.2026.1.tmp",
            "active.toml.tmp-x",
            "adaptivedpi.log.1.old.",
            "..active.toml",
            "active.toml.1.2.3.4.tmp",
            ".config.lock.bak",
            "active.toml.old.working",
            "active.toml.old.",
            "активный.toml.tmp-1",
            ".active.toml.4242.old",
            ".active.toml.4x42.7.old",
            ".active.toml.old",
            "active.toml.old",
            ".active.toml.4242.7.old.bak",
        ] {
            assert!(!is_owned_entry(name, &owned), "{name} must stay foreign");
        }
    }
    #[test]
    fn a_driver_marked_absent_after_the_stop_is_success() {
        let mut driver = FakeDriver::new(
            Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys"),
            ServiceState::Running,
        );
        driver.absent = true;
        detach_owned_windivert_driver(
            &driver,
            Path::new(r"C:\Program Files\AdaptiveDPI"),
            test_environment,
            Duration::from_secs(1),
        )
        .expect("an absent driver needs no delete");
        assert_eq!(driver.calls(), vec!["image_path", "query"]);
    }

    #[test]
    fn update_install_record_version_updates_only_product_version() {
        let dir = std::env::temp_dir().join(format!("adpi-install-rec-ver-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(INSTALL_RECORD_FILE);
        assert!(!update_install_record_version(&path, "1.1.0").expect("absent is false"));

        let initial = InstallRecord {
            schema_version: INSTALL_RECORD_SCHEMA_VERSION,
            product_version: "1.0.2".to_owned(),
            service_name: SERVICE_NAME.to_owned(),
            install_id: "test-install-id".to_owned(),
            install_root: PathBuf::from(r"C:\Program Files\AdaptiveDPI"),
            data_root: PathBuf::from(r"C:\ProgramData\AdaptiveDPI"),
        };
        write_install_record(&path, &initial).expect("write initial record");
        assert!(!update_install_record_version(&path, "1.0.2").expect("same version is no-op"));
        assert!(update_install_record_version(&path, "1.1.0").expect("updates version"));

        let updated = read_install_record(&path).expect("read updated record");
        assert_eq!(updated.product_version, "1.1.0");
        assert_eq!(updated.install_id, initial.install_id);
        assert_eq!(updated.install_root, initial.install_root);
        assert_eq!(updated.data_root, initial.data_root);
        let _ = fs::remove_dir_all(&dir);
    }
}
