//! Uninstall orchestration: the embedded CLI removes the recorded service,
//! then the setup removes its own package, shortcuts and uninstall entry and
//! finally schedules itself and an empty install root for deletion.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use adpi_win::installer_windows::schedule_delete_on_reboot;

use crate::install::{cleanup_leftover_staging, is_reparse_point};
use crate::payload::{
    create_protected_staging_subdir, embedded_payload, extract_and_verify_in, SetupError,
    TempPayload,
};
use crate::shortcuts;
use crate::{install_root, service_dir, SetupFailure, CLI_EXE, SETUP_EXE};

/// Files the setup stages below `service\` from the payload.
const PACKAGE_FILES: [&str; 13] = [
    "adpi-cli.exe",
    "adpi-service.exe",
    "adpi-gui.exe",
    "service.toml",
    "domains.toml",
    "strategies.toml",
    "verify-windivert-package.ps1",
    "WinDivert-2.2.2-A.zip",
    "WinDivert-NOTICE.txt",
    "WinDivert-SOURCE-OFFER.txt",
    "LICENSE",
    "README.setup.txt",
    "SHA256SUMS.txt",
];

/// Removes AdaptiveDPI.
pub fn run_uninstall() -> Result<(), SetupFailure> {
    let install_root = install_root()?;
    let service_dir = service_dir()?;
    println!("AdaptiveDPI: удаление");
    let removed = remove_service(&install_root, &service_dir)?;
    shortcuts::remove_shortcuts()?;
    shortcuts::remove_desktop_shortcut()?;
    shortcuts::remove_uninstall_registry()?;
    if removed {
        schedule_leftovers(&install_root)?;
        println!("Готово. AdaptiveDPI удалён.");
    } else {
        println!("AdaptiveDPI не установлен; записи установщика очищены.");
    }
    Ok(())
}

/// Runs `adpi-cli uninstall` from outside the install root.
///
/// The CLI refuses to uninstall while its own image sits inside the install
/// root, and it refuses a root that holds entries it does not own. The setup
/// package below `service\` and the setup copy in the root are therefore moved
/// aside first; a failed uninstall puts them back so the state stays
/// diagnosable and retryable.
fn remove_service(install_root: &Path, service_dir: &Path) -> Result<bool, SetupFailure> {
    remove_service_with(
        install_root,
        service_dir,
        parking_dir,
        |program_files| extract_and_verify_in(embedded_payload(), program_files),
        run_cli,
    )
}

fn remove_service_with(
    install_root: &Path,
    service_dir: &Path,
    parking_fn: impl FnOnce(&Path) -> Result<PathBuf, SetupFailure>,
    extract_fn: impl FnOnce(&Path) -> Result<TempPayload, SetupError>,
    run_cli_fn: impl FnOnce(&Path, &[&str], &Path) -> Result<(), SetupFailure>,
) -> Result<bool, SetupFailure> {
    if let Some(program_files) = install_root.parent() {
        cleanup_leftover_staging(program_files);
    }
    if !install_root.exists() {
        return Ok(false);
    }
    let program_files = install_root.parent().ok_or_else(|| {
        SetupFailure::plain("Не удалось определить каталог Program Files.".to_owned())
    })?;
    let parking = parking_fn(program_files)?;
    let parked_service = parking.join("service");
    let service_parked = match fs::rename(service_dir, &parked_service) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            let _ = fs::remove_dir(&parking);
            return Err(SetupFailure::plain(format!(
                "Не удалось освободить папку службы {}: {error}. Закройте окно AdaptiveDPI и повторите удаление.",
                service_dir.display()
            )));
        }
    };
    let setup_copy = install_root.join(SETUP_EXE);
    let root_shortcut = install_root.join(shortcuts::ROOT_UNINSTALL_SHORTCUT);
    let parked_setup = match park_setup_copy(&setup_copy, &parking) {
        Ok(parked) => parked,
        Err(error) => {
            restore_and_cleanup_parking(
                &parking,
                service_parked.then_some(parked_service.as_path()),
                service_dir,
                None,
                &setup_copy,
                None,
                &root_shortcut,
            );
            return Err(error);
        }
    };
    let parked_shortcut = match park_root_file(&root_shortcut, &parking, "uninstall-shortcut") {
        Ok(parked) => parked,
        Err(error) => {
            restore_and_cleanup_parking(
                &parking,
                service_parked.then_some(parked_service.as_path()),
                service_dir,
                parked_setup.as_deref(),
                &setup_copy,
                None,
                &root_shortcut,
            );
            return Err(error);
        }
    };

    let parked_cli = parked_service.join(CLI_EXE);
    let payload = if service_parked && parked_cli.is_file() {
        None
    } else {
        match extract_fn(program_files) {
            Ok(payload) => Some(payload),
            Err(error) => {
                restore_and_cleanup_parking(
                    &parking,
                    service_parked.then_some(parked_service.as_path()),
                    service_dir,
                    parked_setup.as_deref(),
                    &setup_copy,
                    parked_shortcut.as_deref(),
                    &root_shortcut,
                );
                return Err(error.into());
            }
        }
    };
    let cli = if service_parked && parked_cli.is_file() {
        parked_cli
    } else if let Some(payload) = &payload {
        let cli = payload.dir().join(CLI_EXE);
        if !cli.is_file() {
            restore_and_cleanup_parking(
                &parking,
                service_parked.then_some(parked_service.as_path()),
                service_dir,
                parked_setup.as_deref(),
                &setup_copy,
                parked_shortcut.as_deref(),
                &root_shortcut,
            );
            return Err(SetupFailure::plain(
                "Не найден adpi-cli.exe: удаление невозможно. Переустановите AdaptiveDPI."
                    .to_owned(),
            ));
        }
        cli
    } else {
        restore_and_cleanup_parking(
            &parking,
            service_parked.then_some(parked_service.as_path()),
            service_dir,
            parked_setup.as_deref(),
            &setup_copy,
            parked_shortcut.as_deref(),
            &root_shortcut,
        );
        return Err(SetupFailure::plain(
            "Не найден adpi-cli.exe: удаление невозможно. Переустановите AdaptiveDPI.".to_owned(),
        ));
    };

    println!("Удаляю службу AdaptiveDPI...");
    if let Err(error) = run_cli_fn(&cli, &["uninstall"], &parking) {
        restore_and_cleanup_parking(
            &parking,
            service_parked.then_some(parked_service.as_path()),
            service_dir,
            parked_setup.as_deref(),
            &setup_copy,
            parked_shortcut.as_deref(),
            &root_shortcut,
        );
        return Err(error);
    }

    if service_parked {
        remove_parked_package(&parked_service)?;
    }
    let mut parked_scheduled = false;
    if let Some(parked) = parked_shortcut {
        if fs::remove_file(&parked).is_err() {
            let _ = schedule_delete_on_reboot(&parked);
            parked_scheduled = true;
        }
    }
    if let Some(parked) = parked_setup {
        if fs::remove_file(&parked).is_err() {
            let _ = schedule_delete_on_reboot(&parked);
            parked_scheduled = true;
        }
    }
    // Only an empty parking directory is removed immediately; if removal fails
    // or a parked shortcut or setup binary was scheduled for reboot deletion,
    // schedule the parking directory as well.
    if fs::remove_dir(&parking).is_err() || parked_scheduled {
        let _ = schedule_delete_on_reboot(&parking);
    }
    Ok(true)
}

fn restore_and_cleanup_parking(
    parking: &Path,
    parked_service: Option<&Path>,
    service_dir: &Path,
    parked_setup: Option<&Path>,
    setup_copy: &Path,
    parked_shortcut: Option<&Path>,
    root_shortcut: &Path,
) {
    if let Some(parked) = parked_service {
        restore(parked, service_dir, true);
    }
    restore_setup(parked_setup, setup_copy);
    restore_setup(parked_shortcut, root_shortcut);
    // Only remove empty parking; leftovers are preserved intentionally.
    let _ = fs::remove_dir(parking);
}

fn restore(parked_service: &Path, service_dir: &Path, service_parked: bool) {
    if service_parked {
        let _ = fs::rename(parked_service, service_dir);
    }
}

fn restore_setup(parked_setup: Option<&Path>, setup_copy: &Path) {
    if let Some(parked) = parked_setup {
        let _ = fs::rename(parked, setup_copy);
    }
}

/// Moves an optional root file (such as `Удалить AdaptiveDPI.lnk`) into parking so
/// `adpi-cli uninstall` sees a clean root and failed uninstalls can restore it.
fn park_root_file(
    path: &Path,
    parking: &Path,
    label: &str,
) -> Result<Option<PathBuf>, SetupFailure> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось проверить {}: {error}",
            path.display()
        ))),
        Ok(_) => {
            let parked = parking.join(format!("{label}.parked-{}", std::process::id()));
            fs::rename(path, &parked).map_err(|error| {
                SetupFailure::plain(format!(
                    "Не удалось временно переместить {}: {error}",
                    path.display()
                ))
            })?;
            Ok(Some(parked))
        }
    }
}

/// Parks the installed setup copy in `parking` so `adpi-cli uninstall` sees a
/// clean root and a failed uninstall can restore it.
fn park_setup_copy(setup_copy: &Path, parking: &Path) -> Result<Option<PathBuf>, SetupFailure> {
    match fs::symlink_metadata(setup_copy) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось проверить {}: {error}",
            setup_copy.display()
        ))),
        Ok(_) => {
            let parked = parking.join(format!("{SETUP_EXE}.old-{}", std::process::id()));
            fs::rename(setup_copy, &parked).map_err(|error| {
                SetupFailure::plain(format!(
                    "Закройте окно AdaptiveDPI и повторите удаление: {error}"
                ))
            })?;
            Ok(Some(parked))
        }
    }
}

fn is_old_binary_backup(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("adpi-gui.exe.old-") || lower.starts_with("adpi-cli.exe.old-")
}

fn is_file_locked_error(error: &std::io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
    )
}

/// Removes the package files from the parked directory and the directory
/// itself when nothing foreign remains.
fn remove_parked_package(parked: &Path) -> Result<(), SetupFailure> {
    for name in PACKAGE_FILES {
        match fs::remove_file(parked.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось удалить файл пакета {name}: {error}"
                )))
            }
        }
    }
    let mut reboot_scheduled = false;
    if let Ok(entries) = fs::read_dir(parked) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if !is_old_binary_backup(&name_str) {
                continue;
            }
            let path = entry.path();
            let is_regular_file = fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.file_type().is_file() && !is_reparse_point(&meta));
            if !is_regular_file {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) if is_file_locked_error(&error) => {
                    if schedule_delete_on_reboot(&path).is_ok() {
                        reboot_scheduled = true;
                    } else {
                        println!(
                            "Не удалось запланировать удаление старого файла {name_str}: {error}"
                        );
                    }
                }
                Err(error) => {
                    return Err(SetupFailure::plain(format!(
                        "Не удалось удалить файл пакета {name_str}: {error}"
                    )))
                }
            }
        }
    }
    let remaining: Vec<String> = fs::read_dir(parked)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    if remaining.is_empty() {
        let _ = fs::remove_dir(parked);
    } else if !reboot_scheduled {
        println!(
            "В папке службы остались посторонние файлы ({}); они сохранены.",
            remaining.join(", ")
        );
    } else {
        let _ = schedule_delete_on_reboot(parked);
    }
    Ok(())
}

/// Schedules the install root (and a remaining setup copy) for deletion.
///
/// A root with preserved foreign files is kept and named instead.
fn schedule_leftovers(install_root: &Path) -> Result<(), SetupFailure> {
    let entries: Vec<String> = match fs::read_dir(install_root) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось прочитать {}: {error}",
                install_root.display()
            )))
        }
    };
    if entries.is_empty() {
        schedule_delete_on_reboot(install_root).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось запланировать удаление {}: {error}",
                install_root.display()
            ))
        })?;
    } else if entries.len() == 1 && entries[0].eq_ignore_ascii_case(SETUP_EXE) {
        schedule_delete_on_reboot(&install_root.join(SETUP_EXE)).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось запланировать удаление установщика: {error}"
            ))
        })?;
        schedule_delete_on_reboot(install_root).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось запланировать удаление {}: {error}",
                install_root.display()
            ))
        })?;
    } else {
        println!(
            "В {} остались файлы ({}); каталог сохранён.",
            install_root.display(),
            entries.join(", ")
        );
    }
    Ok(())
}

fn run_cli(cli: &Path, args: &[&str], working_directory: &Path) -> Result<(), SetupFailure> {
    let status = Command::new(cli)
        .args(args)
        // The install root must never be the working directory of the
        // process that removes it.
        .current_dir(working_directory)
        .status()
        .map_err(|error| {
            SetupFailure::plain(format!("Не удалось запустить {}: {error}", cli.display()))
        })?;
    if !status.success() {
        return Err(SetupFailure::plain(format!(
            "Удаление службы не удалось. Подробности выше (код {status})."
        )));
    }
    Ok(())
}

/// A fresh ACL-protected scratch directory under `program_files` for files
/// that must leave the install root during uninstall.
fn parking_dir(program_files: &Path) -> Result<PathBuf, SetupFailure> {
    create_protected_staging_subdir(program_files, ".adpi-setup-uninstall").map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось создать защищённый временный каталог: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;

    use super::{remove_parked_package, remove_service_with};
    use crate::install::STAGING_DIR;
    use crate::payload::SetupError;
    use crate::{PRODUCT_DIR, SERVICE_SUBDIR};

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("adpi-uninstall-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn extract_failure_restores_service_and_removes_empty_parking_and_staging() {
        let program_files = scratch("extract-fail-restore");
        let install_root = program_files.join(PRODUCT_DIR);
        let service_dir = install_root.join(SERVICE_SUBDIR);
        fs::create_dir_all(&service_dir).expect("service dir");
        fs::write(service_dir.join("foreign.txt"), b"keep me").expect("foreign file");

        let leftover_staging = program_files.join(STAGING_DIR);
        fs::create_dir_all(&leftover_staging).expect("leftover staging");
        fs::write(leftover_staging.join("stale.txt"), b"stale").expect("stale file");

        let parking_created = RefCell::new(None);
        let err = remove_service_with(
            &install_root,
            &service_dir,
            |base| {
                let dir = base.join(".adpi-setup-uninstall-test");
                fs::create_dir(&dir).expect("parking dir");
                *parking_created.borrow_mut() = Some(dir.clone());
                Ok(dir)
            },
            |_| Err(SetupError::Placeholder),
            |_, _, _| panic!("run_cli must not be called when extract fails"),
        )
        .expect_err("extract failure must propagate");

        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read(service_dir.join("foreign.txt")).expect("service dir restored"),
            b"keep me"
        );
        let parking_path = parking_created.into_inner().expect("parking was created");
        assert!(
            !parking_path.exists(),
            "empty parking directory must be removed after restore"
        );
        assert!(
            !leftover_staging.exists(),
            "leftover staging directory must be cleaned during uninstall"
        );

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn restore_preserves_parking_directory_when_leftovers_remain() {
        let program_files = scratch("extract-fail-leftovers");
        let install_root = program_files.join(PRODUCT_DIR);
        let service_dir = install_root.join(SERVICE_SUBDIR);
        fs::create_dir_all(&service_dir).expect("service dir");
        fs::write(service_dir.join("foreign.txt"), b"keep me").expect("foreign file");

        let parking_created = RefCell::new(None);
        let err = remove_service_with(
            &install_root,
            &service_dir,
            |base| {
                let dir = base.join(".adpi-setup-uninstall-leftovers");
                fs::create_dir(&dir).expect("parking dir");
                *parking_created.borrow_mut() = Some(dir.clone());
                Ok(dir)
            },
            |_| {
                // Simulate a conflicting non-empty directory recreated before restore runs.
                fs::create_dir_all(&service_dir).expect("conflicting service dir");
                fs::write(service_dir.join("conflict.txt"), b"busy").expect("conflict file");
                Err(SetupError::Placeholder)
            },
            |_, _, _| panic!("run_cli must not be called"),
        )
        .expect_err("extract failure must propagate");

        assert!(!err.to_string().is_empty());
        let parking_path = parking_created.into_inner().expect("parking was created");
        assert!(
            parking_path.exists(),
            "non-empty parking directory must be kept when restore leaves files behind"
        );
        assert_eq!(
            fs::read(parking_path.join("service").join("foreign.txt"))
                .expect("parked file preserved"),
            b"keep me"
        );

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn uninstall_cleans_leftover_staging_when_install_root_is_absent() {
        let program_files = scratch("absent-root-staging");
        let install_root = program_files.join(PRODUCT_DIR);
        let service_dir = install_root.join(SERVICE_SUBDIR);
        let leftover_staging = program_files.join(STAGING_DIR);
        fs::create_dir_all(&leftover_staging).expect("leftover staging");
        fs::write(leftover_staging.join("stale.txt"), b"stale").expect("stale file");

        let removed = remove_service_with(
            &install_root,
            &service_dir,
            |_| panic!("parking must not be created when install root is absent"),
            |_| panic!("extract must not be called"),
            |_, _, _| panic!("run_cli must not be called"),
        )
        .expect("missing install root is ok");

        assert!(!removed);
        assert!(!leftover_staging.exists());

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn remove_parked_package_deletes_gui_binary_without_leftovers() {
        let root = scratch("remove-parked-gui");
        let parked = root.join("service");
        fs::create_dir_all(&parked).expect("parked service dir");
        for name in [
            "adpi-cli.exe",
            "adpi-service.exe",
            "adpi-gui.exe",
            "adpi-gui.exe.old-123-0",
            "adpi-cli.exe.old-123-1",
        ] {
            fs::write(parked.join(name), b"bin").expect("write stub");
        }

        super::remove_parked_package(&parked).expect("remove_parked_package");
        assert!(!parked.exists(), "parked dir must be removed when empty");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_parks_setup_copy_and_restores_on_failure() {
        let program_files = scratch("setup-copy-rollback");
        let install_root = program_files.join(PRODUCT_DIR);
        let service_dir = install_root.join(SERVICE_SUBDIR);
        fs::create_dir_all(&service_dir).expect("service dir");
        fs::write(service_dir.join("adpi-cli.exe"), b"cli").expect("cli stub");
        let setup_copy = install_root.join(crate::SETUP_EXE);
        fs::write(&setup_copy, b"setup").expect("setup stub");

        let err = remove_service_with(
            &install_root,
            &service_dir,
            |pf| {
                let p = pf.join("parking");
                fs::create_dir_all(&p).expect("parking");
                Ok(p)
            },
            |_| panic!("extract must not be called when parked cli exists"),
            |_cli, _args, _parking| {
                assert!(
                    !setup_copy.exists(),
                    "adpi-setup.exe must be parked before adpi-cli uninstall"
                );
                Err(crate::SetupFailure::plain("simulated failure".to_owned()))
            },
        )
        .expect_err("simulated cli failure must propagate");
        assert!(err.to_string().contains("simulated failure"));
        assert_eq!(
            fs::read(&setup_copy).expect("setup copy restored after failure"),
            b"setup"
        );

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn uninstall_parks_root_shortcut_and_restores_on_failure() {
        let program_files = scratch("root-shortcut-rollback");
        let install_root = program_files.join(PRODUCT_DIR);
        let service_dir = install_root.join(SERVICE_SUBDIR);
        fs::create_dir_all(&service_dir).expect("service dir");
        fs::write(service_dir.join("adpi-cli.exe"), b"cli").expect("cli stub");
        let shortcut = install_root.join(crate::shortcuts::ROOT_UNINSTALL_SHORTCUT);
        fs::write(&shortcut, b"lnk").expect("shortcut stub");

        let err = remove_service_with(
            &install_root,
            &service_dir,
            |pf| {
                let p = pf.join("parking");
                fs::create_dir_all(&p).expect("parking");
                Ok(p)
            },
            |_| panic!("extract must not be called when parked cli exists"),
            |_cli, _args, _parking| {
                assert!(
                    !shortcut.exists(),
                    "root uninstall shortcut must be parked before adpi-cli uninstall"
                );
                Err(crate::SetupFailure::plain("simulated failure".to_owned()))
            },
        )
        .expect_err("simulated cli failure must propagate");

        assert!(err.to_string().contains("simulated failure"));
        assert!(
            shortcut.is_file(),
            "root uninstall shortcut must be restored on failure"
        );
        assert_eq!(fs::read(&shortcut).expect("read restored"), b"lnk");

        // Now verify successful uninstall removes the parked shortcut.
        let removed = remove_service_with(
            &install_root,
            &service_dir,
            |pf| {
                let p = pf.join("parking-ok");
                fs::create_dir_all(&p).expect("parking");
                Ok(p)
            },
            |_| panic!("extract must not be called when parked cli exists"),
            |_cli, _args, _parking| {
                assert!(!shortcut.exists());
                Ok(())
            },
        )
        .expect("uninstall succeeds");
        assert!(removed);
        assert!(!shortcut.exists());

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn remove_parked_package_skips_non_file_old_binary_backup_entries() {
        let parked = scratch("parked-old-dir");
        let fake_backup_dir = parked.join("adpi-gui.exe.old-999");
        fs::create_dir_all(&fake_backup_dir).expect("create fake backup dir");
        let regular_backup = parked.join("adpi-cli.exe.old-111");
        fs::write(&regular_backup, b"old-cli").expect("create regular backup file");

        remove_parked_package(&parked).expect("remove_parked_package succeeds");

        assert!(
            !regular_backup.exists(),
            "regular old binary backup file should be removed"
        );
        assert!(
            fake_backup_dir.is_dir(),
            "directory matching old binary backup prefix must be preserved"
        );

        let _ = fs::remove_dir_all(&parked);
    }
}
