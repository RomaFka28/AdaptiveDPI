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
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Registry::{
    RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
};

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;

use crate::installer::WINDIVERT_DRIVER_SERVICE_NAME;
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

use package::write_new_file;
use path::reject_reparse_components;
#[cfg(test)]
use uninstall::is_product_owned_name;
use win32::{
    io_error, registry_error, registry_string, registry_string_of_type, require_regular_file_path,
    set_registry_dword, set_registry_string, wide_str, KeyGuard,
};

mod event_log;
mod install;
mod package;
mod path;
mod powershell;
mod record;
mod security;
mod sha256;
mod staging;
mod trust_anchor;
mod uninstall;
mod win32;

pub use event_log::{
    event_log_source_matches, require_usable_event_log_key, EVENT_LOG_MARKER_VALUE,
    EVENT_LOG_SOURCE_KEY, EVENT_LOG_SOURCE_SUBKEY,
};

pub use install::{
    LoaderWindivertSelfTest, WindivertInstallOptions, WindivertInstallReport, WindivertInstaller,
    WindivertSelfTest,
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

pub use uninstall::{
    anchor_for_windivert_record, plan_windivert_uninstall, plan_windivert_uninstall_for_production,
    supported_windivert_anchors, uninstall_windivert, uninstall_windivert_with_anchor,
    PlannedRecord, PlannedRemoval, WindivertUninstallPlan, WindivertUninstallReport,
};
#[cfg(debug_assertions)]
pub use uninstall::{
    apply_windivert_plan_with_hook_for_test,
    plan_windivert_uninstall_for_production_with_hook_for_test,
    plan_windivert_uninstall_with_hook_for_test,
};

use event_log::{register_event_log_source, unregister_event_log_source};
use staging::cleanup_staging;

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
