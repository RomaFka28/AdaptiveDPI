//! Windows installer host: the SCM-facing WindowsInstallerHost and the
//! WinDivert driver service backend. ACLs, `owner.sid`, Event Log, staging and
//! the package verifier live in their own sibling modules.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Registry::{
    RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
};

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;

use crate::installer::{
    windivert_data_root_file_names, windivert_install_root_file_names,
    WINDIVERT_DRIVER_SERVICE_NAME, WINDIVERT_SYS_FILE,
};
use crate::service_manager::{Scm, ServiceControlError, ServiceState, SERVICE_WAIT_TIMEOUT};
use crate::service_manager_windows::{
    map_scm_error, map_service_state, ServiceManagerAccess, WindowsScm,
};

use super::event_log::{register_event_log_source, unregister_event_log_source};
use super::install::{LoaderWindivertSelfTest, WindivertInstallOptions, WindivertInstaller};
use super::package::{ScriptWindivertVerifier, VerifiedWindivertPackage};
use super::path::validate_local_filesystem_path;
use super::security::{
    create_secured_directory, write_owner_sid_file, DATA_ROOT_SDDL_TRUSTED, INSTALL_ROOT_SDDL,
};
use super::staging::{
    cleanup_staging, create_protected_staging_directory, reap_stale_staging_roots,
};
use super::trust_anchor::pinned_windivert_trust_anchor;
use super::uninstall::{plan_windivert_uninstall_for_production, uninstall_windivert};
use super::win32::{io_error, registry_string_of_type, wide_str, KeyGuard};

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
            // A failed metadata read cannot prove the driver is not ours.
            // Failing closed here keeps uninstall retryable instead of
            // leaving delete-pending files as "preserved".
            Err(error) => {
                return Err(ServiceControlError::Io(format!(
                    "{} cannot be inspected: {error}",
                    sys.display()
                )))
            }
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
        *self
            .prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verified);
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
        let Some(verified) = self
            .prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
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
