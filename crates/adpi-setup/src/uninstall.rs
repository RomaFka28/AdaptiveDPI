//! Uninstall orchestration: the embedded CLI removes the recorded service,
//! then the setup removes its own package, shortcuts and uninstall entry and
//! finally schedules itself and an empty install root for deletion.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use adpi_win::installer_windows::schedule_delete_on_reboot;

use crate::payload::{embedded_payload, extract_and_verify};
use crate::shortcuts;
use crate::{install_root, service_dir, SetupFailure, CLI_EXE, SETUP_EXE};

/// Files the setup stages below `service\` from the payload.
const PACKAGE_FILES: [&str; 12] = [
    "adpi-cli.exe",
    "adpi-service.exe",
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
    if !install_root.exists() {
        return Ok(false);
    }
    let parking = parking_dir()?;
    let parked_service = parking.join("service");
    let service_parked = match fs::rename(service_dir, &parked_service) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось освободить папку службы {}: {error}. Закройте окно AdaptiveDPI и повторите удаление.",
                service_dir.display()
            )))
        }
    };
    let setup_copy = install_root.join(SETUP_EXE);
    let parked_setup = park_setup_copy(&setup_copy, &parking)?;

    let parked_cli = parked_service.join(CLI_EXE);
    let payload = if service_parked && parked_cli.is_file() {
        None
    } else {
        match extract_and_verify(embedded_payload()) {
            Ok(payload) => Some(payload),
            Err(error) => {
                restore(&parked_service, service_dir, service_parked);
                restore_setup(parked_setup.as_deref(), &setup_copy);
                return Err(error.into());
            }
        }
    };
    let cli = if service_parked && parked_cli.is_file() {
        parked_cli
    } else if let Some(payload) = &payload {
        let cli = payload.dir().join(CLI_EXE);
        if !cli.is_file() {
            restore(&parked_service, service_dir, service_parked);
            restore_setup(parked_setup.as_deref(), &setup_copy);
            let _ = fs::remove_dir(&parking);
            return Err(SetupFailure::plain(
                "Не найден adpi-cli.exe: удаление невозможно. Переустановите AdaptiveDPI."
                    .to_owned(),
            ));
        }
        cli
    } else {
        restore(&parked_service, service_dir, service_parked);
        restore_setup(parked_setup.as_deref(), &setup_copy);
        let _ = fs::remove_dir(&parking);
        return Err(SetupFailure::plain(
            "Не найден adpi-cli.exe: удаление невозможно. Переустановите AdaptiveDPI.".to_owned(),
        ));
    };

    println!("Удаляю службу AdaptiveDPI...");
    if let Err(error) = run_cli(&cli, &["uninstall"], &parking) {
        restore(&parked_service, service_dir, service_parked);
        restore_setup(parked_setup.as_deref(), &setup_copy);
        let _ = fs::remove_dir(&parking);
        return Err(error);
    }

    if service_parked {
        remove_parked_package(&parked_service)?;
    }
    if let Some(parked) = parked_setup {
        if fs::remove_file(&parked).is_err() {
            let _ = schedule_delete_on_reboot(&parked);
        }
    }
    // Only an empty parking directory is removed; preserved foreign files
    // keep it in place.
    let _ = fs::remove_dir(&parking);
    Ok(true)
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

/// Moves or deletes the installed setup copy, which blocks the CLI uninstall.
fn park_setup_copy(setup_copy: &Path, parking: &Path) -> Result<Option<PathBuf>, SetupFailure> {
    match fs::symlink_metadata(setup_copy) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось проверить {}: {error}",
            setup_copy.display()
        ))),
        Ok(_) => match fs::remove_file(setup_copy) {
            Ok(()) => Ok(None),
            Err(_) => {
                let parked = parking.join(format!("{SETUP_EXE}.old-{}", std::process::id()));
                fs::rename(setup_copy, &parked).map_err(|error| {
                    SetupFailure::plain(format!(
                        "Закройте окно AdaptiveDPI и повторите удаление: {error}"
                    ))
                })?;
                Ok(Some(parked))
            }
        },
    }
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
    } else {
        println!(
            "В папке службы остались посторонние файлы ({}); они сохранены.",
            remaining.join(", ")
        );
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

/// A fresh scratch directory for files that must leave the install root.
fn parking_dir() -> Result<PathBuf, SetupFailure> {
    let base = std::env::temp_dir();
    for counter in 0..1000 {
        let candidate = base.join(format!(
            "AdaptiveDPI-Setup-uninstall-{}-{counter}",
            std::process::id()
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось создать временный каталог: {error}"
                )))
            }
        }
    }
    Err(SetupFailure::plain(
        "Не удалось создать временный каталог.".to_owned(),
    ))
}
