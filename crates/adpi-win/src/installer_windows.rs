//! Windows host for the installer: ACLs, owner.sid and the Event Log source.
//!
//! Directories are created with an explicit protected DACL, so nothing is
//! inherited from a broad parent such as the program files root. The
//! interactive user keeps read access where the CLI needs it, while every
//! write right stays with SYSTEM and Administrators.
//!
//! `owner.sid` is created through a temporary file with the same protected
//! DACL, sealed to the Administrators owner required by
//! [crate::owner_file::OwnerFilePolicy::default], flushed and then renamed.
//! A non-elevated process cannot set that owner, so the helper fails with
//! [ServiceControlError::AdminRequired] and removes the temporary file.
//!
//! The Event Log source lives at the fixed key
//! `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI`.
//! Registration accepts only a newly created key and stores a per-install
//! marker next to `EventMessageFile`. An existing key is never modified, and
//! unregister removes the source only when both the marker and the message file
//! belong to the install passed by the caller.

use std::fs::File as StdFile;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;

// The WinDivert payload names are part of the cross-platform install contract;
// they are defined in [crate::installer] and re-exported here so every existing
// `installer_windows::WINDIVERT_*` path keeps working.
pub use crate::installer::{
    windivert_data_root_file_names, windivert_install_root_file_names,
    WINDIVERT_DATA_ROOT_FILE_NAMES, WINDIVERT_DLL_FILE, WINDIVERT_INSTALL_ROOT_FILE_NAMES,
    WINDIVERT_LICENSE_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_RECORD_FILE,
    WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SYS_FILE,
};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use windows_sys::Win32::System::Registry::{
    RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
};

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;

use crate::installer::{
    CONFIG_FILES, INSTALL_RECORD_FILE, OWNER_SID_FILE, SERVICE_BINARY_FILE,
    WINDIVERT_DRIVER_SERVICE_NAME,
};
use crate::service_manager::{Scm, ServiceControlError, ServiceState, SERVICE_WAIT_TIMEOUT};
use crate::service_manager_windows::{
    map_scm_error, map_service_state, ServiceManagerAccess, WindowsScm,
};

pub use crate::owner_file::MAX_OWNER_SID_BYTES;
pub use path::validate_local_filesystem_path;
#[cfg(debug_assertions)]
pub use path::validate_local_path_with_drive_type_for_test;
pub use sha256::{sha256_bytes_hex, sha256_file_hex};
pub use trust_anchor::{
    parse_windivert_trust_anchor, pinned_windivert_trust_anchor, WindivertTrustAnchor,
    WindivertX64Anchor, WINDIVERT_NOTICE_TEXT, WINDIVERT_SOURCE_OFFER_TEXT,
    WINDIVERT_TRUST_ANCHOR_JSON,
};
pub use windows_sys::Win32::System::Registry::{REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY};

use path::reject_reparse_components;
use sha256::sha256_handle;
use trust_anchor::validate_windivert_anchor;
use win32::{
    io_error, is_plain_directory, record_error, registry_error, registry_string,
    registry_string_of_type, require_regular_file_path, set_registry_dword, set_registry_string,
    wide_str, KeyGuard,
};

mod event_log;
mod package;
mod path;
mod powershell;
mod record;
mod security;
mod sha256;
mod staging;
mod trust_anchor;
mod win32;

pub use event_log::{
    event_log_source_matches, require_usable_event_log_key, EVENT_LOG_MARKER_VALUE,
    EVENT_LOG_SOURCE_KEY, EVENT_LOG_SOURCE_SUBKEY,
};

pub use package::{
    copy_archive_capped, inspect_zip_limits, verify_archive_pin, ScriptWindivertVerifier,
    VerifiedWindivertFile, VerifiedWindivertPackage, WindivertPackageKind,
    WindivertPackageVerifier,
};
#[cfg(debug_assertions)]
pub use powershell::validate_verifier_script_for_test;
pub use powershell::{
    decode_code_page_strict, decode_console_output, decode_console_output_strict,
    resolve_system_powershell, system_powershell, system_powershell_path, validate_verifier_script,
    validate_verifier_script_object, SystemPowerShell,
};

pub use record::{
    read_windivert_record, WindivertFileRecord, WindivertInstallRecord, WindivertRecordOwnership,
    WindivertRecordWriteFailure, WINDIVERT_RECORD_MAX_BYTES, WINDIVERT_RECORD_SCHEMA_VERSION,
};
#[cfg(debug_assertions)]
pub use record::{write_windivert_record_with_fault, RecordWriteFault};

pub use security::{
    create_secured_directory, owner_sid_sddl, read_path_security, set_dacl_sddl,
    validate_ancestor_path, validate_owner_sid_value, verifier_acl_policy, verify_owner_sid_file,
    write_aces_are_trusted, write_owner_sid_file, PathAce, PathSecurity, DATA_ROOT_SDDL,
    DATA_ROOT_SDDL_TRUSTED, INSTALL_ROOT_SDDL,
};

#[cfg(debug_assertions)]
pub use staging::{
    cleanup_empty_directory_for_test, cleanup_staging_with_hook_for_test,
    create_protected_staging_directory_for_test,
    create_protected_staging_directory_with_identity_failure_for_test,
    remove_stage_if_identity_for_test, stage_creator_is_alive_for_test, stage_identity_for_test,
    stage_ownership_for_test,
};
pub use staging::{
    create_protected_staging_directory, reap_stale_staging_directories, reap_stale_staging_roots,
    ProtectedStaging, STAGE_LOCK_FILE, STAGE_MARKER_FILE, STAGE_MARKER_PREFIX, STAGING_ROOT_SDDL,
};

use event_log::{register_event_log_source, unregister_event_log_source};
use package::{reject_unexpected_binaries, write_new_file};
use record::{validate_windivert_record, with_record_residue, write_windivert_record_owned};
use staging::{cleanup_staging, delete_open_object, finish_delete, open_no_follow, DeleteOutcome};

/// Optional WinDivert package staged into the same install root as the
/// service.
#[derive(Clone, Debug)]
pub struct WindowsWindivertConfig {
    /// Caller-supplied local .zip archive.
    pub package: PathBuf,
    /// Task 8 verifier script that performs archive, file and signature checks.
    pub verifier_script: PathBuf,
    /// Administrator-protected root that must contain the verifier script.
    pub verifier_root: PathBuf,
}

/// Windows installer host: SCM backend plus ACL, owner.sid and Event Log
/// helpers.
pub struct WindowsInstallerHost {
    scm: WindowsScm,
    windivert: Option<WindowsWindivertConfig>,
    prepared: Mutex<Option<VerifiedWindivertPackage>>,
}

impl WindowsInstallerHost {
    /// Creates the host and verifies that the local SCM is reachable.
    ///
    /// # Errors
    ///
    /// Forwards [WindowsScm::new].
    pub fn new() -> Result<Self, ServiceControlError> {
        Ok(Self {
            scm: WindowsScm::new()?,
            windivert: None,
            prepared: Mutex::new(None),
        })
    }

    /// Creates the host around an existing SCM backend.
    #[must_use]
    pub const fn with_scm(scm: WindowsScm) -> Self {
        Self {
            scm,
            windivert: None,
            prepared: Mutex::new(None),
        }
    }

    /// Installs the pinned WinDivert package after the control plane.
    ///
    /// The package is verified before any file is written. Without this
    /// option an install behaves exactly as before and leaves WinDivert
    /// untouched.
    #[must_use]
    pub fn with_windivert(
        mut self,
        package: PathBuf,
        verifier_script: PathBuf,
        verifier_root: PathBuf,
    ) -> Self {
        self.windivert = Some(WindowsWindivertConfig {
            package,
            verifier_script,
            verifier_root,
        });
        self
    }
}

impl crate::installer::InstallerHost for WindowsInstallerHost {
    fn scm(&self) -> &dyn Scm {
        &self.scm
    }

    fn current_user_sid(&self) -> Result<String, ServiceControlError> {
        crate::ipc_server::current_user_sid()
            .map_err(|error| io_error(format!("the interactive user SID is unavailable: {error}")))
    }

    fn prepare_install_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        create_secured_directory(path, INSTALL_ROOT_SDDL)
    }

    fn prepare_data_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        create_secured_directory(path, DATA_ROOT_SDDL_TRUSTED)
    }

    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError> {
        write_owner_sid_file(path, sid)
    }

    fn register_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        register_event_log_source(install_root, install_id)
    }

    fn unregister_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        unregister_event_log_source(install_root, install_id)
    }

    fn detach_windivert_driver(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        // A reparse point cannot prove which file the driver maps, so the
        // driver is left alone. A missing file is different: the service may
        // still be registered to this install's path after a partial attempt,
        // and the path comparison below is the ownership proof.
        let sys = install_root.join(WINDIVERT_SYS_FILE);
        match std::fs::symlink_metadata(&sys) {
            Ok(metadata)
                if !metadata.is_file()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
            {
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Ok(()),
        }
        crate::installer::detach_owned_windivert_driver(
            &WindowsWindivertDriver,
            install_root,
            |name| std::env::var(name).ok(),
            SERVICE_WAIT_TIMEOUT,
        )
    }

    fn prepare_windivert(&self, staging_parent: &Path) -> Result<(), ServiceControlError> {
        let Some(config) = &self.windivert else {
            return Ok(());
        };
        validate_local_filesystem_path(&config.package, "the WinDivert package")?;
        validate_local_filesystem_path(&config.verifier_script, "the WinDivert verifier script")?;
        validate_local_filesystem_path(
            &config.verifier_root,
            "the WinDivert verifier protected root",
        )?;
        let anchor = pinned_windivert_trust_anchor()?;
        let staging = create_protected_staging_directory(staging_parent)?;
        let verifier = match ScriptWindivertVerifier::new_prepared_staging(
            config.verifier_script.clone(),
            config.verifier_root.clone(),
        ) {
            Ok(verifier) => verifier,
            Err(error) => {
                let expected = Some(staging.identity());
                let (path, lock, _identity) = staging.into_parts();
                let _ = cleanup_staging(&path, Some(lock), expected);
                return Err(error);
            }
        };
        let verified = verifier.verify_in_staging(&config.package, &anchor, staging)?;
        *self.prepared.lock().expect("prepared package lock") = Some(verified);
        Ok(())
    }

    fn install_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<(), ServiceControlError> {
        let Some(config) = &self.windivert else {
            return Ok(());
        };
        let Some(verified) = self.prepared.lock().expect("prepared package lock").take() else {
            return Err(io_error(
                "the WinDivert package was not verified before final installation",
            ));
        };
        let anchor = pinned_windivert_trust_anchor()?;
        let verifier = ScriptWindivertVerifier::new(
            config.verifier_script.clone(),
            config.verifier_root.clone(),
            data_root.to_path_buf(),
        )?;
        WindivertInstaller::new(&verifier, &LoaderWindivertSelfTest, anchor).install_verified(
            &WindivertInstallOptions {
                package: config.package.clone(),
                install_root: install_root.to_path_buf(),
                data_root: data_root.to_path_buf(),
            },
            verified,
        )?;
        Ok(())
    }

    fn reap_stale_staging(
        &self,
        data_root: &Path,
        staging_parent: &Path,
    ) -> Result<(), ServiceControlError> {
        reap_stale_staging_roots(data_root, staging_parent)
    }

    fn preflight_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<crate::installer::WindivertRemoval, ServiceControlError> {
        let plan = plan_windivert_uninstall_for_production(install_root, data_root)?;
        Ok(crate::installer::WindivertRemoval {
            removed: Vec::new(),
            preserved: plan.preserved,
        })
    }

    fn uninstall_windivert(
        &self,
        install_root: &Path,
        data_root: &Path,
    ) -> Result<crate::installer::WindivertRemoval, ServiceControlError> {
        let report = uninstall_windivert(install_root, data_root)?;
        Ok(crate::installer::WindivertRemoval {
            removed: report.removed,
            preserved: report.preserved,
        })
    }

    fn install_root_extra_entries(&self) -> &'static [&'static str] {
        windivert_install_root_file_names()
    }

    fn data_root_extra_entries(&self) -> &'static [&'static str] {
        windivert_data_root_file_names()
    }
}

/// Registry value of the WinDivert driver service that names its SYS file.
const WINDIVERT_IMAGE_PATH_VALUE: &str = "ImagePath";

/// SCM and registry backend of [crate::installer::WindivertDriver].
struct WindowsWindivertDriver;

impl crate::installer::WindivertDriver for WindowsWindivertDriver {
    fn image_path(&self) -> Result<Option<String>, ServiceControlError> {
        read_windivert_image_path()
    }

    fn query(&self) -> Result<ServiceState, ServiceControlError> {
        let status = windivert_driver_service(ServiceAccess::QUERY_STATUS)?
            .query_status()
            .map_err(map_scm_error)?;
        Ok(map_service_state(status.current_state))
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        windivert_driver_service(ServiceAccess::STOP)?
            .stop()
            .map(|_status| ())
            .map_err(map_scm_error)
    }

    fn delete(&self) -> Result<(), ServiceControlError> {
        windivert_driver_service(ServiceAccess::DELETE)?
            .delete()
            .map_err(map_scm_error)
    }
}

/// Opens the WinDivert driver service with just the rights one operation
/// needs.
fn windivert_driver_service(access: ServiceAccess) -> Result<Service, ServiceControlError> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(map_scm_error)?
        .open_service(WINDIVERT_DRIVER_SERVICE_NAME, access)
        .map_err(map_scm_error)
}

/// Reads the driver service `ImagePath` without changing anything.
///
/// A missing key, a missing value, a value of another type and any access
/// failure are reported as `None`: an unreadable value must never authorize
/// stopping or deleting the driver. REG_SZ and REG_EXPAND_SZ are accepted;
/// the caller expands `%NAME%` variables before comparing the path.
fn read_windivert_image_path() -> Result<Option<String>, ServiceControlError> {
    let subkey = wide_str(&format!(
        r"SYSTEM\CurrentControlSet\Services\{WINDIVERT_DRIVER_SERVICE_NAME}"
    ));
    let mut key: HKEY = null_mut();
    // SAFETY: the subkey is NUL-terminated, no class and no security
    // attributes are needed for a fixed machine key, and the handle is closed
    // by the guard below.
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if opened != ERROR_SUCCESS {
        return Ok(None);
    }
    let guard = KeyGuard(key);
    let value = registry_string_of_type(key, WINDIVERT_IMAGE_PATH_VALUE, true);
    drop(guard);
    Ok(value.ok())
}

// ---------------------------------------------------------------------------
// WinDivert package installation
// ---------------------------------------------------------------------------

/// Runs the loader self-test against the installed files.
pub trait WindivertSelfTest {
    /// Fails closed when the installed package cannot be used.
    ///
    /// # Errors
    ///
    /// Any loader, ABI or driver-version error is fatal to the install.
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError>;
}

/// Production self-test: loads the installed DLL and checks the driver
/// version resource, without starting the driver.
///
/// The loopback packet self-test is owned by Task 6/9 and is intentionally not
/// part of this check. When it lands, it must run here after
/// [crate::windivert_loader::load_from_install_root] and before the install
/// record is published, so a failed loopback still rolls the files back.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoaderWindivertSelfTest;

impl WindivertSelfTest for LoaderWindivertSelfTest {
    fn check(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        crate::windivert_loader::load_from_install_root(install_root)
            .map(|_| ())
            .map_err(|error| {
                io_error(format!(
                    "the installed WinDivert loader self-test failed: {error}"
                ))
            })
    }
}

/// Inputs of one WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallOptions {
    /// Caller-supplied .zip archive or extracted package directory.
    pub package: PathBuf,
    /// Existing install root that receives the five package files.
    pub install_root: PathBuf,
    /// Existing data root that receives the WinDivert record.
    pub data_root: PathBuf,
}

/// Result of a successful WinDivert package install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindivertInstallReport {
    /// Recorded files in install order.
    pub files: Vec<WindivertFileRecord>,
    /// Package form that was accepted.
    pub package_kind: WindivertPackageKind,
    /// Verified archive SHA-256; None for a directory.
    pub package_sha256: Option<String>,
    /// Verified archive size; None for a directory.
    pub package_size: Option<u64>,
}

/// Result of a WinDivert uninstall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallReport {
    /// Recorded files removed by this call.
    pub removed: Vec<String>,
    /// Files left in place because they are foreign or modified.
    pub preserved: Vec<String>,
}

/// Installs a verified package into an existing install root.
pub struct WindivertInstaller<'a> {
    verifier: &'a dyn WindivertPackageVerifier,
    self_test: &'a dyn WindivertSelfTest,
    anchor: WindivertTrustAnchor,
}

impl<'a> WindivertInstaller<'a> {
    /// Creates an installer from an injected verifier, self-test and anchor.
    #[must_use]
    pub fn new(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
        anchor: WindivertTrustAnchor,
    ) -> Self {
        Self {
            verifier,
            self_test,
            anchor,
        }
    }

    /// Creates an installer with the pinned repository anchor.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] when the embedded anchor cannot be
    /// parsed or validated.
    pub fn with_pinned_anchor(
        verifier: &'a dyn WindivertPackageVerifier,
        self_test: &'a dyn WindivertSelfTest,
    ) -> Result<Self, ServiceControlError> {
        Ok(Self::new(
            verifier,
            self_test,
            pinned_windivert_trust_anchor()?,
        ))
    }

    /// Verifies the package, copies exactly the owned files, self-tests the
    /// result and publishes the WinDivert record.
    ///
    /// Verification and all destination preflight checks happen before the
    /// first write. Any later failure removes only files created by this call.
    ///
    /// # Errors
    ///
    /// Returns [ServiceControlError::Io] for a rejected package, a missing or
    /// foreign destination, a failed copy or self-test, or a record failure.
    pub fn install(
        &self,
        options: &WindivertInstallOptions,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_with_hook(options, |_| Ok(()))
    }

    /// Installs an already verified immutable package.
    ///
    /// Production uses this after [crate::installer::InstallerHost::prepare_windivert] verified
    /// the package before any final root or service write.
    ///
    /// # Errors
    ///
    /// Forwards the artifact-install errors.
    pub fn install_verified(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
    ) -> Result<WindivertInstallReport, ServiceControlError> {
        self.install_verified_with_hook(options, verified, |_| Ok(()))
    }

    fn install_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        validate_windivert_anchor(&self.anchor)?;
        validate_local_filesystem_path(&options.package, "the WinDivert package")?;
        let verified = self.verifier.verify(&options.package, &self.anchor)?;
        self.install_verified_with_hook(options, verified, after_copy)
    }

    fn install_verified_with_hook<F>(
        &self,
        options: &WindivertInstallOptions,
        verified: VerifiedWindivertPackage,
        after_copy: F,
    ) -> Result<WindivertInstallReport, ServiceControlError>
    where
        F: FnOnce(&Path) -> Result<(), ServiceControlError>,
    {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(format!(
                "{} must be a .zip archive with a verified SHA-256; extracted directories are diagnostic-only",
                options.package.display()
            )));
        }
        self.validate_verified(&verified)?;

        if !is_plain_directory(&options.install_root)? {
            return Err(io_error(format!(
                "the install root {} must be an existing plain directory",
                options.install_root.display()
            )));
        }
        if !is_plain_directory(&options.data_root)? {
            return Err(io_error(format!(
                "the data root {} must be an existing plain directory",
                options.data_root.display()
            )));
        }

        let record_path = options.data_root.join(WINDIVERT_RECORD_FILE);
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let destination = options.install_root.join(name);
            match std::fs::symlink_metadata(&destination) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(io_error(format!(
                        "{} cannot be inspected: {error}",
                        destination.display()
                    )))
                }
                Ok(_) => {
                    return Err(io_error(format!(
                        "{} already exists; refusing to overwrite it",
                        destination.display()
                    )))
                }
            }
        }
        match std::fs::symlink_metadata(&record_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(io_error(format!(
                    "{} cannot be inspected: {error}",
                    record_path.display()
                )))
            }
            Ok(_) => {
                return Err(io_error(format!(
                    "{} already exists; refusing to overwrite it",
                    record_path.display()
                )))
            }
        }

        let files = ordered_verified_files(&verified, &self.anchor)?;
        let record = WindivertInstallRecord {
            schema_version: WINDIVERT_RECORD_SCHEMA_VERSION,
            product: self.anchor.product.clone(),
            version: self.anchor.version.clone(),
            package_kind: verified.kind.as_str().to_owned(),
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
            publisher_thumbprint: verified.publisher_thumbprint.clone(),
            files: files
                .iter()
                .map(|file| WindivertFileRecord {
                    name: file.name.clone(),
                    sha256: file.sha256.clone(),
                    size: file.size,
                })
                .collect(),
        };

        let mut created: Vec<PathBuf> = Vec::new();
        let result = (|| -> Result<(), ServiceControlError> {
            for file in &files {
                let destination = options.install_root.join(&file.name);
                copy_file_new(&file.path, &destination)?;
                created.push(destination);
            }
            after_copy(&options.install_root)?;
            // The bytes that landed in the install root must match the pinned
            // package before the loader self-test maps the DLL. A mismatch
            // rolls back without ever loading the image.
            verify_installed_files(&options.install_root, &files)?;
            self.self_test.check(&options.install_root)?;
            match write_windivert_record_owned(&record_path, &record, |_, _| None) {
                Ok(()) => Ok(()),
                Err(failure) => {
                    let residue = failure.ownership.cleanup_created();
                    Err(with_record_residue(failure.error, &residue))
                }
            }
        })();

        if let Err(error) = result {
            for path in created.iter().rev() {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }

        Ok(WindivertInstallReport {
            files: record.files,
            package_kind: verified.kind,
            package_sha256: verified.package_sha256.clone(),
            package_size: verified.package_size,
        })
    }

    fn validate_verified(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        if verified.kind != WindivertPackageKind::Zip {
            return Err(io_error(
                "the WinDivert installer accepts only a .zip archive with a verified SHA-256",
            ));
        }
        if verified
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&self.anchor.package_sha256))
            || verified.package_size != Some(self.anchor.package_size)
        {
            return Err(io_error(
                "the verified archive does not match the pinned SHA-256 or size",
            ));
        }
        if !verified
            .publisher_thumbprint
            .eq_ignore_ascii_case(&self.anchor.x64.publisher_thumbprint)
        {
            return Err(io_error(
                "the verified package publisher does not match the pinned thumbprint",
            ));
        }
        for name in WINDIVERT_INSTALL_ROOT_FILE_NAMES {
            let matches = verified
                .files
                .iter()
                .filter(|file| file.name.eq_ignore_ascii_case(name))
                .count();
            if matches != 1 {
                return Err(io_error(format!(
                    "the verified package must contain exactly one {name}, found {matches}"
                )));
            }
        }
        if verified.files.len() != WINDIVERT_INSTALL_ROOT_FILE_NAMES.len() {
            return Err(io_error(
                "the verified package contains files this installer does not own",
            ));
        }
        if !is_plain_directory(&verified.root)? {
            return Err(io_error(
                "the verified package root must be a plain directory",
            ));
        }
        if !is_plain_directory(&verified.documents_root)? {
            return Err(io_error(
                "the verified document root must be a plain directory",
            ));
        }
        let canonical_root = std::fs::canonicalize(&verified.root).map_err(|error| {
            io_error(format!(
                "the verified package root {} cannot be resolved: {error}",
                verified.root.display()
            ))
        })?;
        let canonical_documents =
            std::fs::canonicalize(&verified.documents_root).map_err(|error| {
                io_error(format!(
                    "the verified document root {} cannot be resolved: {error}",
                    verified.documents_root.display()
                ))
            })?;
        for file in &verified.files {
            require_regular_file_path(&file.path, "verified package file")?;
            let canonical = std::fs::canonicalize(&file.path).map_err(|error| {
                io_error(format!(
                    "{} cannot be resolved: {error}",
                    file.path.display()
                ))
            })?;
            let binary = file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name)
                || file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name);
            let document = file.name.eq_ignore_ascii_case(&self.anchor.notice_file)
                || file
                    .name
                    .eq_ignore_ascii_case(&self.anchor.source_offer_file);
            let allowed_root = if document {
                &canonical_documents
            } else {
                &canonical_root
            };
            if !canonical.starts_with(allowed_root) {
                return Err(io_error(format!(
                    "{} resolves outside its verified staging root",
                    file.path.display()
                )));
            }
            if binary && !canonical.starts_with(&canonical_root) {
                return Err(io_error(format!(
                    "{} must come from the verified package root",
                    file.path.display()
                )));
            }
            let (sha256, size) = sha256_file_hex(&file.path)?;
            if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
                return Err(io_error(format!(
                    "{} does not match the verified SHA-256 or size",
                    file.path.display()
                )));
            }
            if file.name.eq_ignore_ascii_case(&self.anchor.x64.dll_name) {
                if !sha256.eq_ignore_ascii_case(&self.anchor.x64.dll_sha256)
                    || size != self.anchor.x64.dll_size
                {
                    return Err(io_error(
                        "the DLL does not match the pinned SHA-256 or size",
                    ));
                }
            } else if file.name.eq_ignore_ascii_case(&self.anchor.x64.sys_name)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.x64.sys_sha256)
                    || size != self.anchor.x64.sys_size)
            {
                return Err(io_error(
                    "the SYS does not match the pinned SHA-256 or size",
                ));
            } else if file.name.eq_ignore_ascii_case(&self.anchor.license_file)
                && (!sha256.eq_ignore_ascii_case(&self.anchor.license_sha256)
                    || size != self.anchor.license_size)
            {
                return Err(io_error(
                    "the LICENSE does not match the pinned SHA-256 or size",
                ));
            }
        }
        self.validate_document_contents(verified)?;
        reject_unexpected_binaries(&verified.root, &self.anchor)?;
        Ok(())
    }

    fn validate_document_contents(
        &self,
        verified: &VerifiedWindivertPackage,
    ) -> Result<(), ServiceControlError> {
        let license = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(&self.anchor.license_file))
            .ok_or_else(|| io_error("the verified package is missing the LGPL license"))?;
        let text = std::fs::read_to_string(&license.path).map_err(|error| {
            io_error(format!(
                "the LGPL license {} cannot be read: {error}",
                license.path.display()
            ))
        })?;
        let lower = text.to_ascii_lowercase();
        if !lower.contains("lesser general public license") && !lower.contains("lgpl") {
            return Err(io_error(format!(
                "{} does not contain an LGPL marker",
                license.path.display()
            )));
        }

        for (name, expected) in [
            (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT),
            (WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SOURCE_OFFER_TEXT),
        ] {
            let file = verified
                .files
                .iter()
                .find(|file| file.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| io_error(format!("the verified package is missing {name}")))?;
            let actual = std::fs::read(&file.path).map_err(|error| {
                io_error(format!("{} cannot be read: {error}", file.path.display()))
            })?;
            if actual != expected.as_bytes() {
                return Err(io_error(format!(
                    "{} does not match the authored LGPL document",
                    file.path.display()
                )));
            }
        }
        Ok(())
    }
}

fn ordered_verified_files<'a>(
    verified: &'a VerifiedWindivertPackage,
    anchor: &WindivertTrustAnchor,
) -> Result<Vec<&'a VerifiedWindivertFile>, ServiceControlError> {
    let mut ordered = Vec::with_capacity(WINDIVERT_INSTALL_ROOT_FILE_NAMES.len());
    for expected in [
        &anchor.x64.dll_name,
        &anchor.x64.sys_name,
        &anchor.license_file,
        &anchor.notice_file,
        &anchor.source_offer_file,
    ] {
        let file = verified
            .files
            .iter()
            .find(|file| file.name.eq_ignore_ascii_case(expected))
            .ok_or_else(|| io_error(format!("the verified package is missing {expected:?}")))?;
        ordered.push(file);
    }
    Ok(ordered)
}

fn verify_installed_files(
    install_root: &Path,
    files: &[&VerifiedWindivertFile],
) -> Result<(), ServiceControlError> {
    for file in files {
        let destination = install_root.join(&file.name);
        let (sha256, size) = sha256_file_hex(&destination)?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || size != file.size {
            return Err(io_error(format!(
                "{} does not match the verified package after copying",
                destination.display()
            )));
        }
    }
    Ok(())
}

fn copy_file_new(source: &Path, destination: &Path) -> Result<(), ServiceControlError> {
    require_regular_file_path(source, "package file")?;
    let mut input = StdFile::open(source)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", source.display())))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            io_error(format!(
                "{} cannot be created: {error}",
                destination.display()
            ))
        })?;
    let copied = std::io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
    if let Err(error) = copied {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(io_error(format!(
            "{} cannot be copied to {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}

/// Removes only files named by the WinDivert record whose bytes still match.
///
/// A missing record is a no-op. A foreign or modified file is preserved and
/// reported; it is never overwritten or deleted. The record is removed only
/// after every recorded file has been processed, so a failure stays retryable.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for a malformed record and
/// [ServiceControlError::Io] when an owned file or the record cannot be
/// removed.
/// One file the plan expects to delete, with the identity and checks that
/// apply must revalidate through an open handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRemoval {
    /// Recorded file name below the install root.
    pub name: String,
    /// Volume serial number of the validated object.
    pub volume: u32,
    /// File index of the validated object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the validated bytes.
    pub sha256: String,
    /// Byte length of the validated object.
    pub size: u64,
}

/// Identity of the windivert.json record captured at plan time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRecord {
    /// Volume serial number of the record object.
    pub volume: u32,
    /// File index of the record object.
    pub file_index: u64,
    /// Owner and DACL observed at plan time.
    pub security: PathSecurity,
    /// SHA-256 of the record bytes read at plan time.
    pub sha256: String,
    /// Byte length of the record.
    pub size: u64,
}

/// Plan of the files a WinDivert uninstall would remove or preserve.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindivertUninstallPlan {
    /// Recorded files whose bytes and pins match, with their identity.
    pub removable: Vec<PlannedRemoval>,
    /// Files left in place because they are foreign or modified. Unreadable recorded
    /// files abort the preflight instead.
    pub preserved: Vec<String>,
    /// Identity of windivert.json when it existed at plan time.
    pub record: Option<PlannedRecord>,
}

/// Returns the anchors this build will uninstall against.
///
/// History is explicit: an old install is only removable when its record's
/// package SHA-256 and version match an entry here. Unknown records are kept.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the current embedded anchor is
/// invalid.
pub fn supported_windivert_anchors() -> Result<Vec<WindivertTrustAnchor>, ServiceControlError> {
    Ok(vec![pinned_windivert_trust_anchor()?])
}

/// Selects the supported anchor for an existing record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] when the record's package hash
/// or version is not in the supported history. The caller must preserve every
/// recorded file and keep windivert.json.
pub fn anchor_for_windivert_record(
    record: &WindivertInstallRecord,
) -> Result<WindivertTrustAnchor, ServiceControlError> {
    let anchors = supported_windivert_anchors()?;
    for anchor in anchors {
        if record.version == anchor.version
            && record
                .package_sha256
                .as_deref()
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&anchor.package_sha256))
        {
            return Ok(anchor);
        }
    }
    Err(record_error(format!(
        "windivert.json package {} version {} is not in the supported anchor history. No files were deleted and windivert.json was preserved. Manual recovery: keep both roots and windivert.json, re-run the installer version that produced this record, or verify and remove only the recorded files listed in windivert.json, then delete windivert.json and the service/data records manually",
        record.package_sha256.as_deref().unwrap_or("<none>"),
        record.version
    )))
}

/// Plans a production uninstall using the anchor selected from the record.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable or unknown
/// record before anything is deleted.
pub fn plan_windivert_uninstall_for_production(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_for_production_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    plan_windivert_uninstall_for_production_with_hook(install_root, data_root, hook)
}

fn plan_windivert_uninstall_for_production_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    let Some(record_bytes) = record_bytes else {
        let anchor = pinned_windivert_trust_anchor()?;
        return plan_windivert_uninstall_with_bytes(install_root, data_root, &anchor, None, |_| {
            Ok(())
        });
    };
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    let anchor = anchor_for_windivert_record(&record)?;
    hook(&record_path)?;
    plan_windivert_uninstall_with_bytes(
        install_root,
        data_root,
        &anchor,
        Some(record_bytes),
        |_| Ok(()),
    )
}

/// Builds the removal plan without deleting anything.
///
/// This is the preflight used before the service or Event Log is touched. It
/// validates the record, pins and every install-root entry. The record bytes
/// are read once and the same bytes are parsed, hashed and compared with the
/// open handle.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] for an unreadable install root or file.
pub fn plan_windivert_uninstall(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallPlan, ServiceControlError> {
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, |_| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn plan_windivert_uninstall_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let record_bytes = read_record_bytes_if_exists(&record_path)?;
    plan_windivert_uninstall_with_bytes(install_root, data_root, anchor, record_bytes, hook)
}

fn read_record_bytes_if_exists(record_path: &Path) -> Result<Option<Vec<u8>>, ServiceControlError> {
    match std::fs::symlink_metadata(record_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(record_error(format!(
                "{} cannot be inspected: {error}",
                record_path.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(record_error(format!(
                    "{} must be a regular file without reparse points",
                    record_path.display()
                )));
            }
        }
    }
    let bytes = std::fs::read(record_path).map_err(|error| {
        record_error(format!("{} cannot be read: {error}", record_path.display()))
    })?;
    if bytes.len() as u64 > WINDIVERT_RECORD_MAX_BYTES {
        return Err(record_error(format!(
            "{} is larger than {WINDIVERT_RECORD_MAX_BYTES} bytes",
            record_path.display()
        )));
    }
    Ok(Some(bytes))
}

fn plan_windivert_uninstall_with_bytes<F>(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
    record_bytes: Option<Vec<u8>>,
    mut hook: F,
) -> Result<WindivertUninstallPlan, ServiceControlError>
where
    F: FnMut(&Path) -> Result<(), ServiceControlError>,
{
    validate_windivert_anchor(anchor)?;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut plan = WindivertUninstallPlan::default();
    let Some(record_bytes) = record_bytes else {
        collect_unrecorded_entries(install_root, &[], &mut plan.preserved)?;
        plan.preserved.sort_unstable();
        plan.preserved.dedup();
        return Ok(plan);
    };
    hook(&record_path)?;
    let record: WindivertInstallRecord =
        serde_json::from_slice(&record_bytes).map_err(|error| {
            record_error(format!(
                "{} is not a valid WinDivert install record: {error}",
                record_path.display()
            ))
        })?;
    validate_windivert_record(&record)?;
    if record.version != anchor.version
        || record
            .package_sha256
            .as_deref()
            .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchor.package_sha256))
    {
        return Err(record_error(
            "windivert.json does not match the supplied trust anchor; recorded files and the record were preserved",
        ));
    }
    match std::fs::symlink_metadata(install_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be inspected: {error}",
                install_root.display()
            )))
        }
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io_error(format!(
                    "the install root {} must be a plain directory",
                    install_root.display()
                )));
            }
        }
    }
    let (record_sha256, record_size) = sha256_bytes_hex(&record_bytes)?;
    match open_no_follow(
        &record_path,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )? {
        Some(object) => {
            if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            {
                return Err(record_error(format!(
                    "{} is not a plain record file",
                    record_path.display()
                )));
            }
            let observed = sha256_handle(object.handle.0, &record_path.display().to_string())?;
            if !observed.eq_ignore_ascii_case(&record_sha256) || object.size != record_size {
                return Err(record_error(format!(
                    "{} changed while the uninstall plan was built",
                    record_path.display()
                )));
            }
            plan.record = Some(PlannedRecord {
                volume: object.volume,
                file_index: object.index,
                security: object.security,
                sha256: record_sha256,
                size: record_size,
            });
        }
        None => {
            return Err(record_error(format!(
                "{} disappeared while the uninstall plan was built",
                record_path.display()
            )));
        }
    }
    for file in &record.files {
        let path = install_root.join(&file.name);
        let Some(object) = open_no_follow(
            &path,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            plan.preserved.push(file.name.clone());
            continue;
        }
        if let Some((expected_hash, expected_size)) = anchored_file_pin(&file.name, anchor)? {
            if !file.sha256.eq_ignore_ascii_case(&expected_hash) || file.size != expected_size {
                plan.preserved.push(file.name.clone());
                continue;
            }
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&file.sha256) || object.size != file.size {
            plan.preserved.push(file.name.clone());
            continue;
        }
        plan.removable.push(PlannedRemoval {
            name: file.name.clone(),
            volume: object.volume,
            file_index: object.index,
            security: object.security,
            sha256,
            size: object.size,
        });
    }
    collect_unrecorded_entries(install_root, &record.files, &mut plan.preserved)?;
    plan.preserved.sort_unstable();
    plan.preserved.dedup();
    Ok(plan)
}

/// Removes recorded files after validating their pins against the embedded
/// anchor.
///
/// # Errors
///
/// Forwards [uninstall_windivert_with_anchor].
pub fn uninstall_windivert(
    install_root: &Path,
    data_root: &Path,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall_for_production(install_root, data_root)?;
    apply_windivert_plan(install_root, data_root, plan)
}

/// Removes recorded files after validating their pins against an explicit
/// anchor.
///
/// Production callers use [uninstall_windivert] with the embedded anchor.
/// Tests use this entry point to exercise the same validation with synthetic
/// package bytes.
///
/// # Errors
///
/// Returns [ServiceControlError::InstallRecord] for an unusable record and
/// [ServiceControlError::Io] when a planned removal fails.
pub fn uninstall_windivert_with_anchor(
    install_root: &Path,
    data_root: &Path,
    anchor: &WindivertTrustAnchor,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    let plan = plan_windivert_uninstall(install_root, data_root, anchor)?;
    apply_windivert_plan(install_root, data_root, plan)
}

fn apply_windivert_plan(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
) -> Result<WindivertUninstallReport, ServiceControlError> {
    apply_windivert_plan_with_hook(install_root, data_root, plan, |_, _| Ok(()))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn apply_windivert_plan_with_hook_for_test<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    apply_windivert_plan_with_hook(install_root, data_root, plan, hook)
}

fn apply_windivert_plan_with_hook<F>(
    install_root: &Path,
    data_root: &Path,
    plan: WindivertUninstallPlan,
    mut hook: F,
) -> Result<WindivertUninstallReport, ServiceControlError>
where
    F: FnMut(&Path, &str) -> Result<(), ServiceControlError>,
{
    let WindivertUninstallPlan {
        removable,
        preserved,
        record,
    } = plan;
    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let mut report = WindivertUninstallReport {
        removed: Vec::new(),
        preserved,
    };
    for planned in removable {
        let path = install_root.join(&planned.name);
        let Some(object) = open_no_follow(
            &path,
            DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ,
        )?
        else {
            continue;
        };
        if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            || object.volume != planned.volume
            || object.index != planned.file_index
            || object.size != planned.size
            || object.security != planned.security
        {
            report.preserved.push(planned.name);
            continue;
        }
        let sha256 = sha256_handle(object.handle.0, &path.display().to_string())?;
        if !sha256.eq_ignore_ascii_case(&planned.sha256) {
            report.preserved.push(planned.name);
            continue;
        }
        hook(&path, &planned.name)?;
        delete_open_object(&object, &planned.name)?;
        match finish_delete(object, &path) {
            DeleteOutcome::Absent => report.removed.push(planned.name),
            DeleteOutcome::StillPresent => report.preserved.push(planned.name),
        }
    }
    // A preserved foreign payload file keeps windivert.json: it is the
    // ownership evidence a later elevated retry needs, and deleting it would
    // orphan those files. The record is retried once every recorded file is
    // gone.
    if report.preserved.is_empty() {
        if let Some(planned) = record {
            match open_no_follow(
                &record_path,
                DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ,
            )? {
                None => {}
                Some(object) => {
                    if object.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        || object.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                        || object.volume != planned.volume
                        || object.index != planned.file_index
                        || object.size != planned.size
                        || object.security != planned.security
                    {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    let sha256 =
                        sha256_handle(object.handle.0, &record_path.display().to_string())?;
                    if !sha256.eq_ignore_ascii_case(&planned.sha256) {
                        return Err(record_error(format!(
                            "{} changed after the uninstall plan; the record was preserved",
                            record_path.display()
                        )));
                    }
                    hook(&record_path, WINDIVERT_RECORD_FILE)?;
                    delete_open_object(&object, WINDIVERT_RECORD_FILE)?;
                    if finish_delete(object, &record_path) == DeleteOutcome::StillPresent {
                        return Err(record_error(format!(
                            "{} is still present after deletion (delete pending); retry the uninstall",
                            record_path.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(report)
}

fn anchored_file_pin(
    name: &str,
    anchor: &WindivertTrustAnchor,
) -> Result<Option<(String, u64)>, ServiceControlError> {
    if name.eq_ignore_ascii_case(&anchor.x64.dll_name) {
        return Ok(Some((
            anchor.x64.dll_sha256.to_ascii_lowercase(),
            anchor.x64.dll_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.x64.sys_name) {
        return Ok(Some((
            anchor.x64.sys_sha256.to_ascii_lowercase(),
            anchor.x64.sys_size,
        )));
    }
    if name.eq_ignore_ascii_case(&anchor.license_file) {
        return Ok(Some((
            anchor.license_sha256.to_ascii_lowercase(),
            anchor.license_size,
        )));
    }
    // The notice and source offer are authored installer documents, not
    // bytes from the archived package. Their authority for an existing record
    // is the hash/size recorded at install time; comparing them with the
    // current embedded text would make every record mismatch after a wording
    // revision and orphan otherwise valid files.
    Ok(None)
}

fn is_product_owned_name(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    name.eq_ignore_ascii_case(SERVICE_BINARY_FILE)
        || name.eq_ignore_ascii_case(INSTALL_RECORD_FILE)
        || name.eq_ignore_ascii_case(OWNER_SID_FILE)
        || name.eq_ignore_ascii_case(WINDIVERT_RECORD_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STATE_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_LOCK_FILE)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_BACKUP_DIR)
        || name.eq_ignore_ascii_case(adpi_config::UPDATE_STAGING_DIR)
        || adpi_config::UPDATE_PAYLOAD_FILES
            .iter()
            .any(|payload| name.eq_ignore_ascii_case(payload))
        || CONFIG_FILES
            .iter()
            .any(|config| name.eq_ignore_ascii_case(config))
        || recorded_files
            .iter()
            .any(|file| file.name.eq_ignore_ascii_case(name))
        || is_product_temporary(name, recorded_files)
}

/// Recognises the atomic temporaries the updater and installers publish in
/// the install root, so an interrupted write is product garbage rather than a
/// preserved foreign file.
fn is_product_temporary(name: &str, recorded_files: &[WindivertFileRecord]) -> bool {
    let rest = name.strip_prefix('.').unwrap_or(name);
    let bases = std::iter::once(SERVICE_BINARY_FILE)
        .chain(std::iter::once(INSTALL_RECORD_FILE))
        .chain(std::iter::once(OWNER_SID_FILE))
        .chain(std::iter::once(WINDIVERT_RECORD_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_STATE_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_LOCK_FILE))
        .chain(std::iter::once(adpi_config::UPDATE_BACKUP_DIR))
        .chain(std::iter::once(adpi_config::UPDATE_STAGING_DIR))
        .chain(adpi_config::UPDATE_PAYLOAD_FILES.iter().copied())
        .chain(CONFIG_FILES.iter().copied())
        .chain(recorded_files.iter().map(|file| file.name.as_str()));
    bases.into_iter().any(|base| {
        // The name is user-controlled and need not be ASCII; slicing at a byte
        // index inside a character would panic, so only accept a boundary that
        // falls after the whole prefix.
        let Some(tail) = rest
            .get(..base.len())
            .filter(|head| head.eq_ignore_ascii_case(base))
            .map(|_| &rest[base.len()..])
        else {
            return false;
        };
        let Some(body) = tail.strip_prefix('.') else {
            return false;
        };
        if body == "tmp" {
            return true;
        }
        if let Some(pid) = body.strip_prefix("tmp-") {
            return !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit());
        }
        // A crashed self-update leaves `.<name>.<pid>.<seq>.old`.
        if let Some(body) = body.strip_suffix(".old") {
            let parts: Vec<&str> = body.split('.').collect();
            return parts.len() == 2
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
        }
        let Some(body) = body.strip_suffix(".tmp") else {
            return false;
        };
        let parts: Vec<&str> = body.split('.').collect();
        matches!(parts.len(), 2 | 3)
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

fn collect_unrecorded_entries(
    install_root: &Path,
    recorded_files: &[WindivertFileRecord],
    preserved: &mut Vec<String>,
) -> Result<(), ServiceControlError> {
    let entries = match std::fs::read_dir(install_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "{} cannot be listed: {error}",
                install_root.display()
            ))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(io_error(
                "the install root contains a non-Unicode entry name",
            ));
        };
        if !is_product_owned_name(&name, recorded_files) {
            preserved.push(name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod windivert_install_order_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct OneShotVerifier(Mutex<Option<VerifiedWindivertPackage>>);

    impl WindivertPackageVerifier for OneShotVerifier {
        fn verify(
            &self,
            _package: &Path,
            _anchor: &WindivertTrustAnchor,
        ) -> Result<VerifiedWindivertPackage, ServiceControlError> {
            Ok(self
                .0
                .lock()
                .expect("verifier lock")
                .take()
                .expect("one verification"))
        }
    }

    struct CountingSelfTest(AtomicUsize);

    impl WindivertSelfTest for CountingSelfTest {
        fn check(&self, _install_root: &Path) -> Result<(), ServiceControlError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn a_destination_hash_mismatch_skips_the_loader_self_test() {
        let root = std::env::temp_dir().join(format!(
            "adpi-windivert-order-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let package = root.join("package");
        let install_root = root.join("install");
        let data_root = root.join("data");
        std::fs::create_dir_all(&package).expect("package");
        std::fs::create_dir_all(&install_root).expect("install root");
        std::fs::create_dir_all(&data_root).expect("data root");
        for (name, bytes) in [
            (WINDIVERT_DLL_FILE, b"synthetic DLL".as_slice()),
            (WINDIVERT_SYS_FILE, b"synthetic SYS".as_slice()),
            (
                WINDIVERT_LICENSE_FILE,
                b"GNU Lesser General Public License version 3".as_slice(),
            ),
            (WINDIVERT_NOTICE_FILE, WINDIVERT_NOTICE_TEXT.as_bytes()),
            (
                WINDIVERT_SOURCE_OFFER_FILE,
                WINDIVERT_SOURCE_OFFER_TEXT.as_bytes(),
            ),
        ] {
            std::fs::write(package.join(name), bytes).expect("package file");
        }
        let mut anchor = pinned_windivert_trust_anchor().expect("pinned anchor");
        let mut files = Vec::new();
        for name in [
            WINDIVERT_DLL_FILE,
            WINDIVERT_SYS_FILE,
            WINDIVERT_LICENSE_FILE,
            WINDIVERT_NOTICE_FILE,
            WINDIVERT_SOURCE_OFFER_FILE,
        ] {
            let (sha256, size) = sha256_file_hex(&package.join(name)).expect("digest");
            if name == WINDIVERT_DLL_FILE {
                anchor.x64.dll_sha256 = sha256.clone();
                anchor.x64.dll_size = size;
            } else if name == WINDIVERT_SYS_FILE {
                anchor.x64.sys_sha256 = sha256.clone();
                anchor.x64.sys_size = size;
            }
            files.push(VerifiedWindivertFile::new(
                name.to_owned(),
                package.join(name),
                sha256,
                size,
            ));
        }
        let (license_sha256, license_size) =
            sha256_file_hex(&package.join(WINDIVERT_LICENSE_FILE)).expect("license digest");
        anchor.license_sha256 = license_sha256;
        anchor.license_size = license_size;
        anchor.package_sha256 = "0".repeat(64);
        anchor.package_size = 1;
        let verified = VerifiedWindivertPackage::new(
            WindivertPackageKind::Zip,
            Some(anchor.package_sha256.clone()),
            Some(anchor.package_size),
            package.clone(),
            files,
            anchor.x64.publisher_thumbprint.clone(),
        )
        .with_documents_root(package);
        let verifier = OneShotVerifier(Mutex::new(Some(verified)));
        let self_test = CountingSelfTest(AtomicUsize::new(0));
        let installer = WindivertInstaller::new(&verifier, &self_test, anchor);
        let options = WindivertInstallOptions {
            package: root.join("fake.zip"),
            install_root: install_root.clone(),
            data_root,
        };

        let error = installer
            .install_with_hook(&options, |install_root| {
                std::fs::write(install_root.join(WINDIVERT_DLL_FILE), b"tampered")
                    .map_err(|error| io_error(error.to_string()))
            })
            .expect_err("a destination mismatch must fail");

        assert!(error.to_string().contains("after copying"), "{error}");
        assert_eq!(
            self_test.0.load(Ordering::SeqCst),
            0,
            "the loader self-test must not run on a destination mismatch"
        );
        assert_eq!(
            std::fs::read_dir(&install_root)
                .expect("install root")
                .count(),
            0,
            "the failed attempt rolls every copied file back"
        );
        assert!(!options.data_root.join(WINDIVERT_RECORD_FILE).exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod updater_install_root_names {
    use super::*;

    #[test]
    fn updater_artifacts_are_product_owned() {
        for name in [
            adpi_config::UPDATE_STATE_FILE,
            adpi_config::UPDATE_LOCK_FILE,
            adpi_config::UPDATE_BACKUP_DIR,
            adpi_config::UPDATE_STAGING_DIR,
            adpi_config::CLI_BINARY_FILE,
            adpi_config::VERIFIER_SCRIPT_FILE,
            ".adpi-cli.exe.4242.7.tmp",
            ".adpi-cli.exe.tmp",
            ".adpi-cli.exe.tmp-4242",
            ".adpi-service.exe.4242.7.tmp",
            ".adpi-service.exe.4242.7.old",
            ".adpi-service.exe.4242.1700000000.7.tmp",
        ] {
            assert!(
                is_product_owned_name(name, &[]),
                "{name} belongs to the product"
            );
        }
        for name in [
            ".update-backup-evil",
            ".adpi-service.exe.7.tmp",
            ".adpi-service.exe.4242.old",
            ".adpi-service.exe.4x42.7.old",
            ".adpi-cli.exe.tmp-x",
            "\u{430}\u{43a}\u{442}\u{438}\u{432}\u{43d}\u{44b}\u{439}.toml.1.2.tmp",
        ] {
            assert!(
                !is_product_owned_name(name, &[]),
                "{name} must stay foreign"
            );
        }
    }
}
