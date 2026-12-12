//! Windows installer facade: module declarations and the public re-exports.
//!
//! The Windows backend used to live in this one file. It is split by concern:
//! `security` owns ACLs and `owner.sid`, `event_log` the source registration,
//! `staging` protected staging and cleanup, `package` the WinDivert package
//! verifier, `record` the install record, `install`/`uninstall` the two
//! operations, `host` the SCM host and driver service, and `win32`, `path`,
//! `powershell`, `sha256`, `trust_anchor` their low-level helpers.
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
//! [crate::service_manager::ServiceControlError::AdminRequired] and removes the
//! temporary file.
//!
//! The Event Log source lives at the fixed key
//! `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI`.
//! Registration accepts only a newly created key and stores a per-install
//! marker next to `EventMessageFile`. An existing key is never modified, and
//! unregister removes the source only when both the marker and the message file
//! belong to the install passed by the caller.

#[cfg(test)]
use std::path::Path;

// The WinDivert payload names are part of the cross-platform install contract;
// they are defined in [crate::installer] and re-exported here so every existing
// `installer_windows::WINDIVERT_*` path keeps working.
pub use crate::installer::{
    windivert_data_root_file_names, windivert_install_root_file_names,
    WINDIVERT_DATA_ROOT_FILE_NAMES, WINDIVERT_DLL_FILE, WINDIVERT_INSTALL_ROOT_FILE_NAMES,
    WINDIVERT_LICENSE_FILE, WINDIVERT_NOTICE_FILE, WINDIVERT_RECORD_FILE,
    WINDIVERT_SOURCE_OFFER_FILE, WINDIVERT_SYS_FILE,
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

#[cfg(test)]
use crate::service_manager::ServiceControlError;
use package::write_new_file;
use path::reject_reparse_components;
#[cfg(test)]
use uninstall::is_product_owned_name;
use win32::{
    io_error, registry_error, registry_string, require_regular_file_path, set_registry_dword,
    set_registry_string, wide_str, KeyGuard,
};

mod event_log;
mod host;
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

pub use host::{WindowsInstallerHost, WindowsWindivertConfig};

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
pub use win32::schedule_delete_on_reboot;

pub(crate) use staging::process_is_alive;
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
