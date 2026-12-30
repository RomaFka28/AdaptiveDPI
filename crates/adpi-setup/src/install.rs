//! Installation orchestration: the embedded `adpi-cli install`, protected
//! package staging, start and pipeline polling, shortcuts and the uninstall
//! registry entry.
//!
//! A fresh machine runs the full embedded `adpi-cli install` from the
//! temporary payload first: the installer creates both product roots itself
//! and refuses to run when either already exists, so nothing is staged below
//! them before that call. The setup package directory, the setup copy and the
//! bypass polling follow only after a successful install.
//!
//! An existing installation is refreshed in place after the service is
//! stopped: the CLI package and the service binary are replaced, user
//! configuration in `%ProgramData%` is never overwritten, and the service is
//! started again. `adpi-cli install` itself refuses an existing service, so a
//! reinstall must not call it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_temp_suffix() -> String {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
}

use adpi_win::installer_windows::{
    create_secured_directory, pinned_windivert_trust_anchor, read_windivert_record,
    schedule_delete_on_reboot, set_dacl_sddl, uninstall_windivert, LoaderWindivertSelfTest,
    ScriptWindivertVerifier, WindivertInstallOptions, WindivertInstaller, WindivertPackageVerifier,
    WindivertSelfTest, INSTALL_ROOT_SDDL, WINDIVERT_INSTALL_ROOT_FILE_NAMES, WINDIVERT_RECORD_FILE,
};
use adpi_win::service_manager::ServiceStartMode;
use adpi_win::service_manager_windows::{service_autostart, WindowsScm};
use adpi_win::{Scm, ServiceControlError, ServiceState};

use crate::payload::{embedded_payload, extract_and_verify_in, TempPayload};
use crate::shortcuts;
use crate::status::{service_state, status_document, STATUS_TIMEOUT};
use crate::{
    data_root, install_root, service_dir, SetupFailure, CLI_EXE, GUI_EXE, SERVICE_EXE, SETUP_EXE,
};

/// Configuration documents the installer copies into the data root.
const CONFIG_FILES: [&str; 3] = ["service.toml", "domains.toml", "strategies.toml"];
/// Official WinDivert archive inside the payload.
const WINDIVERT_PACKAGE: &str = "WinDivert-2.2.2-A.zip";
/// Verifier script inside the payload.
const WINDIVERT_VERIFIER: &str = "verify-windivert-package.ps1";
/// Installer record inside the data root.
const INSTALL_RECORD: &str = "install.json";
/// How long to wait for the bypass pipeline after `start`.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// Delay between status polls.
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Win32 codes for a file that another process is using.
const SHARING_VIOLATION: i32 = 32;
const LOCK_VIOLATION: i32 = 33;
/// Fixed sibling staging directory below `%ProgramFiles%`.
pub(crate) const STAGING_DIR: &str = ".adpi-setup-staging";

/// Installs or refreshes AdaptiveDPI.
///
/// Returns `Ok(true)` when the pipeline is attached and `adpi-gui.exe` was
/// successfully spawned de-elevated, allowing the installer console to close
/// automatically without waiting for Enter.
pub fn run_install(launch_gui: bool) -> Result<bool, SetupFailure> {
    let install_root = install_root()?;
    let service_dir = service_dir()?;
    let data_root = data_root()?;
    let program_files = install_root.parent().ok_or_else(|| {
        SetupFailure::plain("Не удалось определить каталог Program Files.".to_owned())
    })?;
    let payload = extract_and_verify_in(embedded_payload(), program_files)?;
    let running_exe = std::env::current_exe().map_err(|error| {
        SetupFailure::plain(format!("Не удалось определить путь установщика: {error}"))
    })?;

    println!("AdaptiveDPI: установка");
    if data_root.join(INSTALL_RECORD).is_file() || service_dir.join(CLI_EXE).is_file() {
        reinstall(
            &payload,
            &running_exe,
            &install_root,
            &service_dir,
            &data_root,
            launch_gui,
        )
    } else {
        fresh_install(
            &payload,
            &running_exe,
            &install_root,
            &service_dir,
            launch_gui,
        )
    }
}

fn registered_start_mode() -> Result<ServiceStartMode, SetupFailure> {
    service_autostart(None).map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось прочитать тип запуска службы в SCM: {error}"
        ))
    })
}

fn start_and_check_mode(
    previous: Option<ServiceStartMode>,
    start: impl FnOnce() -> Result<(), SetupFailure>,
    read_mode: impl FnOnce() -> Result<ServiceStartMode, SetupFailure>,
) -> Result<(), SetupFailure> {
    start()?;
    let expected = previous.unwrap_or(ServiceStartMode::Demand);
    let actual = read_mode()?;
    if actual != expected {
        return Err(SetupFailure::plain(format!(
            "Тип запуска службы в SCM после запуска: ожидался {}, получен {}.",
            expected.label(),
            actual.label()
        )));
    }
    Ok(())
}

fn fresh_install(
    payload: &TempPayload,
    running_exe: &Path,
    install_root: &Path,
    service_dir: &Path,
    launch_gui: bool,
) -> Result<bool, SetupFailure> {
    // The installer creates both product roots itself and refuses to run when
    // either already exists, so nothing is staged below them. The payload is
    // staged in a protected sibling directory instead of %TEMP%: the verifier
    // check walks the script's ancestors and rejects an interactive-user
    // directory.
    let program_files = install_root.parent().ok_or_else(|| {
        SetupFailure::plain("Не удалось определить каталог Program Files.".to_owned())
    })?;
    let staging = program_files.join(STAGING_DIR);
    stage_payload(payload.dir(), &staging)?;
    let install = run_install_command(
        &staging.join(CLI_EXE),
        &staging.join(WINDIVERT_PACKAGE),
        &staging.join(WINDIVERT_VERIFIER),
        &staging,
    );
    // The staging tree is disposable either way; a leftover from a crashed
    // run is removed by the next run before it is recreated.
    let _ = fs::remove_dir_all(&staging);
    install?;
    // The service is installed now; from here a failure is recoverable by
    // running the setup again, which takes the reinstall path.
    prepare_directory(install_root).map_err(after_install_error)?;
    prepare_directory(service_dir).map_err(after_install_error)?;
    copy_package(payload.dir(), service_dir).map_err(after_install_error)?;
    let setup_exe = stage_setup_copy(running_exe, install_root).map_err(after_install_error)?;
    let cli = service_dir.join(CLI_EXE);
    start_and_check_mode(None, || run_cli(&cli, &["start"]), registered_start_mode)?;
    let attached = wait_for_pipeline(&cli)?;
    let launch_exe = front_end_launch_exe(service_dir, &setup_exe);
    register_front_end(install_root, &setup_exe, &launch_exe)?;
    print_summary(attached);
    let launched = launch_gui && launch_gui_non_elevated(&launch_exe);
    Ok(attached && launched)
}

/// Copies the verified payload into a protected sibling staging directory.
///
/// The directory sits below `%ProgramFiles%` but outside the product install
/// root: the installer's absent-root preflight still passes, and the verifier
/// script has administrator-protected ancestry. A leftover directory from a
/// crashed run is removed first.
fn stage_payload(payload_dir: &Path, staging: &Path) -> Result<(), SetupFailure> {
    match fs::symlink_metadata(staging) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось проверить {}: {error}",
                staging.display()
            )))
        }
        Ok(meta) if is_reparse_point(&meta) => {
            return Err(SetupFailure::plain(format!(
                "Временная папка {} является ссылкой (reparse point); установка прервана.",
                staging.display()
            )))
        }
        Ok(_) => fs::remove_dir_all(staging).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось удалить прошлую временную папку {}: {error}",
                staging.display()
            ))
        })?,
    }
    create_secured_directory(staging, INSTALL_ROOT_SDDL).map_err(secured_error)?;
    copy_all_payload_files(payload_dir, staging)
}

fn reinstall(
    payload: &TempPayload,
    running_exe: &Path,
    install_root: &Path,
    service_dir: &Path,
    data_root: &Path,
    launch_gui: bool,
) -> Result<bool, SetupFailure> {
    prepare_directory(install_root)?;
    let _lock = adpi_win::update_lock::UpdateLock::acquire(install_root).map_err(|error| {
        SetupFailure::plain(format!("Не удалось заблокировать установку: {error}"))
    })?;
    ensure_no_pending_update(install_root)?;
    let previous_state = scm_state_name()
        .ok_or_else(|| SetupFailure::plain("Не удалось определить состояние службы.".to_owned()))?;
    if !matches!(previous_state.as_str(), "running" | "stopped") {
        return Err(SetupFailure::plain(format!(
            "Служба находится в состоянии {previous_state}; переустановка невозможна."
        )));
    }
    let previous_mode = registered_start_mode()?;
    let mut transaction = ReinstallBackup::prepare(
        payload.dir(),
        install_root,
        service_dir,
        data_root,
        &previous_state,
    )?;
    let mut frontend_started = false;
    let result = (|| {
        if let Some(program_files) = install_root.parent() {
            cleanup_leftover_staging(program_files);
        }
        // The service must be down before any file is replaced; a failed stop is a
        // plain error, not a silent replacement under a running image.
        // Keep the existing SCM registration so reinstall preserves its startup mode.
        ensure_service_stopped(service_dir, payload.dir())?;
        confirm_service_stopped()?;
        if scm_state_name().as_deref() == Some("not_installed") {
            return Err(SetupFailure::plain(
            "Служба AdaptiveDPI не зарегистрирована, хотя файлы установки остались. Удалите AdaptiveDPI через «Параметры → Приложения» и запустите установку снова."
                .to_owned(),
        ));
        }
        prepare_directory(service_dir)?;
        copy_package(payload.dir(), service_dir)?;
        replace_root_binary(payload.dir(), install_root, SERVICE_EXE)?;
        replace_root_binary(payload.dir(), install_root, CLI_EXE)?;
        refresh_windivert_on_reinstall(payload.dir(), install_root, data_root)?;
        let setup_exe = stage_setup_copy(running_exe, install_root)?;
        // Existing user configuration is never overwritten; only missing shipped
        // documents are filled in.
        fill_missing_configs(payload.dir(), data_root, &mut transaction.created_configs)?;
        let cli = service_dir.join(CLI_EXE);
        start_and_check_mode(
            Some(previous_mode),
            || run_cli(&cli, &["start"]),
            registered_start_mode,
        )?;
        let attached = wait_for_pipeline(&cli)?;
        if !attached {
            return Err(SetupFailure::plain(
                "Служба не прошла проверку готовности.".to_owned(),
            ));
        }
        let record_path = data_root.join(INSTALL_RECORD);
        adpi_win::installer::update_install_record_version(&record_path, env!("CARGO_PKG_VERSION"))
            .map_err(|error| {
                SetupFailure::plain(format!(
                    "Не удалось обновить версию в {}: {error}",
                    record_path.display()
                ))
            })?;
        synchronize_legacy_version(install_root)?;
        transaction.mark_frontend_pending()?;
        frontend_started = true;
        let launch_exe = front_end_launch_exe(service_dir, &setup_exe);
        register_front_end(install_root, &setup_exe, &launch_exe)?;
        Ok(launch_exe)
    })();
    match result {
        Ok(launch_exe) => {
            transaction.commit()?;
            print_summary(true);
            let launched = launch_gui && launch_gui_non_elevated(&launch_exe);
            Ok(launched)
        }
        Err(cause) => match transaction.restore(service_dir, &previous_state) {
            Ok(()) if frontend_started => Err(SetupFailure::plain(format!(
                "{cause}. Файлы и служба восстановлены, регистрация ярлыков и удаления могла измениться. Данные восстановления сохранены в {}.",
                transaction.directory.display()
            ))),
            Ok(()) => {
                transaction.commit()?;
                Err(cause)
            }
            Err(error) => Err(SetupFailure::plain(format!(
                "{cause}. Восстановление не завершено: {error}. Резервная копия сохранена в {}.",
                transaction.directory.display()
            ))),
        },
    }
}

/// Stops a running service before a reinstall.
///
/// The live status document is the primary probe; when the service does not
/// answer (it may still be running with a broken IPC), the SCM state decides.
fn ensure_service_stopped(service_dir: &Path, payload_dir: &Path) -> Result<(), SetupFailure> {
    let installed_cli = service_dir.join(CLI_EXE);
    let probe = if installed_cli.is_file() {
        installed_cli
    } else {
        payload_dir.join(CLI_EXE)
    };
    let state = status_document(&probe, Instant::now() + STATUS_TIMEOUT)
        .and_then(|document| service_state(&document))
        .or_else(scm_state_name);
    ensure_service_stopped_with(state.as_deref(), || {
        println!("Останавливаю службу AdaptiveDPI...");
        run_cli(&probe, &["stop"]).map_err(|_| {
            SetupFailure::plain(
                "Не удалось остановить службу AdaptiveDPI. Закройте окно AdaptiveDPI и повторите установку."
                    .to_owned(),
            )
        })
    })
}

fn ensure_service_stopped_with(
    state: Option<&str>,
    stop_fn: impl FnOnce() -> Result<(), SetupFailure>,
) -> Result<(), SetupFailure> {
    if matches!(state, Some("stopped" | "not_installed")) {
        return Ok(());
    }
    stop_fn()
}

/// Refuses to overwrite evidence from an interrupted update.
fn ensure_no_pending_update(root: &Path) -> Result<(), SetupFailure> {
    for name in [
        ".setup-recovery",
        adpi_win::update_lock::UPDATE_LIFECYCLE_FILE,
    ] {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(SetupFailure::plain(format!(
                    "Требуется восстановление по записи {}.",
                    path.display()
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(copy_error(&path, &error)),
        }
    }
    let backups = root.join(".update-backup");
    let entries = match fs::read_dir(&backups) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SetupFailure::plain(format!(
                "Не удалось проверить {}: {error}",
                backups.display()
            )))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            SetupFailure::plain(format!("Не удалось проверить резервные копии: {error}"))
        })?;
        let metadata = fs::symlink_metadata(entry.path()).map_err(|error| {
            SetupFailure::plain(format!("Не удалось проверить резервную копию: {error}"))
        })?;
        if is_reparse_point(&metadata) {
            return Err(SetupFailure::plain(
                "Резервная копия содержит точку повторного анализа.".to_owned(),
            ));
        }
        if metadata.is_dir() {
            let marker = entry.path().join(".rollback-pending");
            match fs::symlink_metadata(&marker) {
                Ok(_) => {
                    return Err(SetupFailure::plain(format!(
                        "Требуется восстановление из {}.",
                        entry.path().display()
                    )))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(SetupFailure::plain(format!(
                        "Не удалось проверить {}: {error}",
                        marker.display()
                    )))
                }
            }
        }
    }
    Ok(())
}

struct SavedFile {
    destination: PathBuf,
    backup: Option<PathBuf>,
}

struct ReinstallBackup {
    directory: PathBuf,
    files: Vec<SavedFile>,
    data_root: PathBuf,
    install_root: PathBuf,
    previous_version: String,
    created_configs: Vec<(PathBuf, Vec<u8>)>,
}

impl ReinstallBackup {
    fn prepare(
        payload: &Path,
        root: &Path,
        service: &Path,
        data: &Path,
        state: &str,
    ) -> Result<Self, SetupFailure> {
        let record = adpi_win::installer::read_install_record(&data.join(INSTALL_RECORD)).map_err(
            |error| SetupFailure::plain(format!("Не удалось проверить запись установки: {error}")),
        )?;
        let options = adpi_win::installer::InstallOptions {
            source_dir: payload.to_owned(),
            program_files_dir: root.parent().unwrap_or(Path::new("")).to_owned(),
            program_data_dir: data.parent().unwrap_or(Path::new("")).to_owned(),
        };
        record.validate(&options).map_err(|error| {
            SetupFailure::plain(format!("Некорректная запись установки: {error}"))
        })?;
        if record.install_root != root || record.data_root != data {
            return Err(SetupFailure::plain(
                "Запись установки указывает на другой каталог.".to_owned(),
            ));
        }
        let directory = root.join(".setup-recovery");
        create_secured_directory(&directory, INSTALL_ROOT_SDDL).map_err(secured_error)?;
        let mut backup = Self {
            directory,
            files: Vec::new(),
            data_root: data.to_owned(),
            install_root: root.to_owned(),
            previous_version: record.product_version,
            created_configs: Vec::new(),
        };
        let result = (|| {
            let mut paths: Vec<(PathBuf, &str, String)> = Vec::new();
            for name in [CLI_EXE, SERVICE_EXE, SETUP_EXE, "install.json"]
                .into_iter()
                .chain(WINDIVERT_INSTALL_ROOT_FILE_NAMES)
            {
                paths.push((root.join(name), "root", name.to_owned()));
            }
            for name in [INSTALL_RECORD, WINDIVERT_RECORD_FILE] {
                paths.push((data.join(name), "data", name.to_owned()));
            }
            for entry in fs::read_dir(payload).map_err(|error| {
                SetupFailure::plain(format!("Не удалось прочитать payload: {error}"))
            })? {
                let entry = entry.map_err(|error| {
                    SetupFailure::plain(format!("Не удалось прочитать payload: {error}"))
                })?;
                if entry.path().is_file() {
                    let name = entry.file_name().into_string().map_err(|_| {
                        SetupFailure::plain("Недопустимое имя файла payload.".to_owned())
                    })?;
                    paths.push((service.join(&name), "service", name));
                }
            }
            let mut manifest = Vec::new();
            for (index, (destination, scope, name)) in paths.into_iter().enumerate() {
                let saved = match fs::symlink_metadata(&destination) {
                    Ok(metadata) if metadata.is_file() && !is_reparse_point(&metadata) => {
                        let folder = backup.directory.join(scope);
                        fs::create_dir_all(&folder).map_err(|error| copy_error(&folder, &error))?;
                        let path = folder.join(&name);
                        fs::copy(&destination, &path)
                            .map_err(|error| copy_error(&destination, &error))?;
                        fs::OpenOptions::new()
                            .write(true)
                            .open(&path)
                            .and_then(|file| file.sync_all())
                            .map_err(|error| copy_error(&path, &error))?;
                        Some(path)
                    }
                    Ok(_) => {
                        return Err(SetupFailure::plain(format!(
                            "Недопустимый файл {}.",
                            destination.display()
                        )))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(copy_error(&destination, &error)),
                };
                manifest.push(serde_json::json!({"index": index, "scope": scope, "name": name, "existed": saved.is_some()}));
                backup.files.push(SavedFile {
                    destination,
                    backup: saved,
                });
            }
            let mut missing_configs = Vec::new();
            for name in CONFIG_FILES {
                if read_optional_file(&data.join(name))?.is_none() {
                    let folder = backup.directory.join("defaults");
                    fs::create_dir_all(&folder).map_err(|error| copy_error(&folder, &error))?;
                    let target = folder.join(name);
                    fs::copy(payload.join(name), &target)
                        .map_err(|error| copy_error(&target, &error))?;
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&target)
                        .and_then(|file| file.sync_all())
                        .map_err(|error| copy_error(&target, &error))?;
                    missing_configs.push(name);
                }
            }
            let manifest = serde_json::json!({"service_state": state, "version": backup.previous_version, "files": manifest, "missing_configs": missing_configs});
            let path = backup.directory.join("recovery.json");
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|error| copy_error(&path, &error))?;
            file.write_all(manifest.to_string().as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| copy_error(&path, &error))?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir_all(&backup.directory);
            return Err(error);
        }
        Ok(backup)
    }

    fn commit(&self) -> Result<(), SetupFailure> {
        fs::remove_dir_all(&self.directory).map_err(|error| {
            SetupFailure::plain(format!(
                "Установка завершена, но не удалось удалить {}: {error}",
                self.directory.display()
            ))
        })
    }

    fn mark_frontend_pending(&self) -> Result<(), SetupFailure> {
        let path = self.directory.join("frontend-pending");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| copy_error(&path, &error))?;
        file.sync_all().map_err(|error| copy_error(&path, &error))
    }

    fn restore(&self, service: &Path, state: &str) -> Result<(), SetupFailure> {
        ensure_service_stopped(service, service)?;
        confirm_service_stopped()?;
        let current_driver = self.data_root.join(WINDIVERT_RECORD_FILE);
        let previous_driver = self.directory.join("data").join(WINDIVERT_RECORD_FILE);
        let current = read_optional_file(&current_driver)?;
        let previous = read_optional_file(&previous_driver)?;
        if current != previous && current.is_some() {
            uninstall_windivert(&self.install_root, &self.data_root).map_err(|error| {
                SetupFailure::plain(format!("Не удалось удалить новый WinDivert: {error}"))
            })?;
        }
        for saved in &self.files {
            match fs::symlink_metadata(&saved.destination) {
                Ok(metadata) if !metadata.is_file() || is_reparse_point(&metadata) => {
                    return Err(SetupFailure::plain(format!(
                        "Недопустимый файл {}.",
                        saved.destination.display()
                    )));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(copy_error(&saved.destination, &error)),
            }
            match &saved.backup {
                Some(source) => {
                    let source_dir = source.parent().expect("backup has a parent");
                    let destination_dir = saved
                        .destination
                        .parent()
                        .expect("destination has a parent");
                    let name = saved
                        .destination
                        .file_name()
                        .and_then(|name| name.to_str())
                        .expect("validated file name");
                    replace_binary_in_dir(source_dir, destination_dir, name)?;
                }
                None => match fs::remove_file(&saved.destination) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(copy_error(&saved.destination, &error)),
                },
            }
        }
        for (path, expected) in &self.created_configs {
            match read_optional_file(path)? {
                Some(current) if current == *expected => {
                    fs::remove_file(path).map_err(|error| copy_error(path, &error))?;
                }
                None => {}
                Some(_) => return Err(SetupFailure::plain(format!(
                    "Конфигурация {} изменилась во время установки и сохранена для ручной проверки.", path.display()
                ))),
            }
        }
        if previous.is_some() {
            LoaderWindivertSelfTest
                .check(&self.install_root)
                .map_err(|error| {
                    SetupFailure::plain(format!(
                        "Восстановленный WinDivert не прошёл проверку: {error}"
                    ))
                })?;
        }
        if state == "running" {
            let cli = service.join(CLI_EXE);
            run_cli(&cli, &["start"])?;
            if !wait_for_version(&cli, &self.previous_version)? {
                return Err(SetupFailure::plain(
                    "Восстановленная служба не прошла проверку готовности.".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn confirm_service_stopped() -> Result<(), SetupFailure> {
    match scm_state_name().as_deref() {
        Some("stopped") => Ok(()),
        state => Err(SetupFailure::plain(format!(
            "SCM не подтвердил остановку службы ({state:?}); файлы не будут заменены."
        ))),
    }
}

fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>, SetupFailure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !is_reparse_point(&metadata) => fs::read(path)
            .map(Some)
            .map_err(|error| copy_error(path, &error)),
        Ok(_) => Err(SetupFailure::plain(format!(
            "Недопустимый файл {}.",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(copy_error(path, &error)),
    }
}

/// SCM state as the same lowercase names the status document uses.
fn scm_state_name() -> Option<String> {
    let scm = WindowsScm::new().ok()?;
    match scm.query() {
        Ok(state) => Some(
            match state {
                ServiceState::Stopped => "stopped",
                ServiceState::Running => "running",
                ServiceState::Paused => "paused",
                ServiceState::StartPending => "start_pending",
                ServiceState::StopPending => "stop_pending",
                ServiceState::ContinuePending => "continue_pending",
                ServiceState::PausePending => "pause_pending",
                ServiceState::NotInstalled => "not_installed",
            }
            .to_owned(),
        ),
        Err(ServiceControlError::NotFound) => Some("not_installed".to_owned()),
        Err(_) => None,
    }
}

/// Ensures a directory exists with the protected install-root DACL.
///
/// A directory that already exists is repaired instead of rejected, so a
/// retried install is not blocked by its own earlier partial run.
fn prepare_directory(path: &Path) -> Result<(), SetupFailure> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_secured_directory(path, INSTALL_ROOT_SDDL).map_err(secured_error)
        }
        Err(error) => Err(SetupFailure::plain(format!(
            "Не удалось проверить {}: {error}",
            path.display()
        ))),
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(SetupFailure::plain(format!(
                    "{} существует и не является каталогом.",
                    path.display()
                )));
            }
            set_dacl_sddl(path, INSTALL_ROOT_SDDL).map_err(secured_error)
        }
    }
}

fn secured_error(error: ServiceControlError) -> SetupFailure {
    match error {
        ServiceControlError::AdminRequired => {
            SetupFailure::plain("Нужны права администратора".to_owned())
        }
        other => SetupFailure::plain(format!("Не удалось подготовить каталог установки: {other}")),
    }
}

/// Files needed only during installation/staging and removed from the persistent `service\` folder.
const INSTALLER_ONLY_FILES: [&str; 4] = [
    SERVICE_EXE,
    WINDIVERT_PACKAGE,
    "SHA256SUMS.txt",
    "README.setup.txt",
];

fn is_installer_only_file(name: &str) -> bool {
    INSTALLER_ONLY_FILES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// Copies every flat payload file into a staging directory.
fn copy_all_payload_files(payload_dir: &Path, dest_dir: &Path) -> Result<(), SetupFailure> {
    let entries = fs::read_dir(payload_dir)
        .map_err(|error| SetupFailure::plain(format!("Не удалось прочитать payload: {error}")))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            SetupFailure::plain(format!("Не удалось прочитать payload: {error}"))
        })?;
        let source = entry.path();
        if !source.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_string_lossy()
            .eq_ignore_ascii_case(GUI_EXE)
        {
            replace_binary_in_dir(payload_dir, dest_dir, GUI_EXE)?;
            continue;
        }
        let destination = dest_dir.join(entry.file_name());
        fs::copy(&source, &destination).map_err(|error| copy_error(&destination, &error))?;
    }
    Ok(())
}

/// Copies runtime payload files into the persistent `service\` directory,
/// skipping and cleaning up installer-only artifacts.
fn copy_package(payload_dir: &Path, service_dir: &Path) -> Result<(), SetupFailure> {
    let entries = fs::read_dir(payload_dir)
        .map_err(|error| SetupFailure::plain(format!("Не удалось прочитать payload: {error}")))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            SetupFailure::plain(format!("Не удалось прочитать payload: {error}"))
        })?;
        let source = entry.path();
        if !source.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let file_name_str = file_name.to_string_lossy();
        if is_installer_only_file(&file_name_str) {
            continue;
        }
        if file_name_str.eq_ignore_ascii_case(GUI_EXE) {
            replace_binary_in_dir(payload_dir, service_dir, GUI_EXE)?;
            continue;
        }
        if file_name_str.eq_ignore_ascii_case(CLI_EXE) {
            replace_binary_in_dir(payload_dir, service_dir, CLI_EXE)?;
            continue;
        }
        let destination = service_dir.join(&file_name);
        fs::copy(&source, &destination).map_err(|error| copy_error(&destination, &error))?;
    }
    for name in INSTALLER_ONLY_FILES {
        let stale = service_dir.join(name);
        match fs::remove_file(&stale) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SetupFailure::plain(format!(
                    "Не удалось удалить устаревший файл {}: {error}",
                    stale.display()
                )))
            }
        }
    }
    Ok(())
}

fn copy_error(path: &Path, error: &std::io::Error) -> SetupFailure {
    if is_sharing_violation(error) {
        SetupFailure::plain("Закройте окно AdaptiveDPI и повторите установку.".to_owned())
    } else {
        SetupFailure::plain(format!(
            "Не удалось скопировать файл {}: {error}",
            path.display()
        ))
    }
}

fn is_sharing_violation(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(SHARING_VIOLATION | LOCK_VIOLATION)
    )
}

/// Best-effort removal of a leftover staging directory from a crashed run.
///
/// Only removes the entry if it exists, is a directory, and is neither a symlink
/// nor a Windows reparse point.
pub(crate) fn cleanup_leftover_staging(program_files: &Path) {
    let staging = program_files.join(STAGING_DIR);
    let Ok(metadata) = fs::symlink_metadata(&staging) else {
        return;
    };
    if !metadata.is_dir() || is_reparse_point(&metadata) {
        return;
    }
    let _ = fs::remove_dir_all(&staging);
}

fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Copies the running setup next to the service with rename-on-replace.
///
/// A running `adpi-setup.exe` (the installed copy or an open status window)
/// cannot be overwritten, but it can be renamed; the new copy then takes the
/// old name and the renamed file is deleted on the next reboot.
fn stage_setup_copy(source: &Path, install_root: &Path) -> Result<PathBuf, SetupFailure> {
    stage_setup_copy_with(source, install_root, |from, to| fs::rename(from, to))
}

fn stage_setup_copy_with(
    source: &Path,
    install_root: &Path,
    mut rename_fn: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<PathBuf, SetupFailure> {
    let destination = install_root.join(SETUP_EXE);
    let suffix = next_temp_suffix();
    let staging = install_root.join(format!("{SETUP_EXE}.new-{suffix}"));
    fs::copy(source, &staging).map_err(|error| setup_copy_error(&destination, &error))?;
    match rename_fn(&staging, &destination) {
        Ok(()) => Ok(destination),
        Err(rename_error) => {
            if !destination.exists() {
                let _ = fs::remove_file(&staging);
                return Err(setup_copy_error(&destination, &rename_error));
            }
            let old = install_root.join(format!("{SETUP_EXE}.old-{suffix}"));
            rename_fn(&destination, &old).map_err(|error| {
                let _ = fs::remove_file(&staging);
                setup_copy_error(&destination, &error)
            })?;
            if let Err(error) = rename_fn(&staging, &destination) {
                let _ = rename_fn(&old, &destination);
                let _ = fs::remove_file(&staging);
                return Err(setup_copy_error(&destination, &error));
            }
            if fs::remove_file(&old).is_err() {
                if let Err(error) = schedule_delete_on_reboot(&old) {
                    println!("Старая копия установщика останется до перезагрузки: {error}");
                }
            }
            Ok(destination)
        }
    }
}

fn setup_copy_error(path: &Path, error: &std::io::Error) -> SetupFailure {
    if is_sharing_violation(error) {
        SetupFailure::plain("Закройте окно AdaptiveDPI и повторите установку.".to_owned())
    } else {
        SetupFailure::plain(format!(
            "Не удалось обновить копию установщика {}: {error}",
            path.display()
        ))
    }
}

/// Replaces a binary in `dest_dir` from `source_dir`, keeping the old one
/// until the new one is in place.
pub(crate) fn replace_binary_in_dir(
    source_dir: &Path,
    dest_dir: &Path,
    binary_name: &str,
) -> Result<(), SetupFailure> {
    let source = source_dir.join(binary_name);
    if !source.is_file() {
        return Err(SetupFailure::plain(format!(
            "В {} нет {binary_name}.",
            source_dir.display()
        )));
    }
    let destination = dest_dir.join(binary_name);
    let suffix = next_temp_suffix();
    let staging = dest_dir.join(format!("{binary_name}.new-{suffix}"));
    fs::copy(&source, &staging).map_err(|error| copy_error(&staging, &error))?;
    let old = dest_dir.join(format!("{binary_name}.old-{suffix}"));
    let had_old = match fs::rename(&destination, &old) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            let _ = fs::remove_file(&staging);
            return Err(copy_error(&destination, &error));
        }
    };
    if let Err(error) = fs::rename(&staging, &destination) {
        if had_old {
            let _ = fs::rename(&old, &destination);
        }
        let _ = fs::remove_file(&staging);
        return Err(copy_error(&destination, &error));
    }
    if had_old && fs::remove_file(&old).is_err() {
        if let Err(error) = schedule_delete_on_reboot(&old) {
            println!("Старый файл {binary_name} останется до перезагрузки: {error}");
        }
    }
    Ok(())
}

/// Replaces an installed binary in `install_root`, keeping the old one until
/// the new one is in place.
fn replace_root_binary(
    payload_dir: &Path,
    install_root: &Path,
    binary_name: &str,
) -> Result<(), SetupFailure> {
    replace_binary_in_dir(payload_dir, install_root, binary_name)
}

/// Refreshes WinDivert in `install_root` during reinstall when the payload
/// ships the WinDivert archive and verifier, verifying the new archive first.
fn refresh_windivert_on_reinstall(
    payload_dir: &Path,
    install_root: &Path,
    data_root: &Path,
) -> Result<(), SetupFailure> {
    let package = payload_dir.join(WINDIVERT_PACKAGE);
    let verifier_script = payload_dir.join(WINDIVERT_VERIFIER);
    if !package.is_file() || !verifier_script.is_file() {
        return Ok(());
    }
    let anchor = pinned_windivert_trust_anchor().map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось загрузить якорь доверия WinDivert: {error}"
        ))
    })?;
    let verifier = ScriptWindivertVerifier::new(
        verifier_script,
        payload_dir.to_path_buf(),
        payload_dir.to_path_buf(),
    )
    .map_err(|error| {
        SetupFailure::plain(format!(
            "Не удалось инициализировать верификатор WinDivert: {error}"
        ))
    })?;
    let verified = verifier.verify(&package, &anchor).map_err(|error| {
        SetupFailure::plain(format!("Не удалось проверить пакет WinDivert: {error}"))
    })?;

    let record_path = data_root.join(WINDIVERT_RECORD_FILE);
    let existing_record = read_windivert_record(&record_path).ok();
    let all_present = WINDIVERT_INSTALL_ROOT_FILE_NAMES
        .iter()
        .all(|name| install_root.join(name).is_file());
    if all_present
        && existing_record
            .as_ref()
            .and_then(|rec| rec.package_sha256.as_deref())
            .zip(verified.package_sha256.as_deref())
            .is_some_and(|(old, new)| old.eq_ignore_ascii_case(new))
    {
        return Ok(());
    }

    if record_path.exists() {
        uninstall_windivert(install_root, data_root).map_err(|error| {
            SetupFailure::plain(format!("Не удалось удалить старый WinDivert: {error}"))
        })?;
    }
    let options = WindivertInstallOptions {
        package,
        install_root: install_root.to_path_buf(),
        data_root: data_root.to_path_buf(),
    };
    WindivertInstaller::new(&verifier, &LoaderWindivertSelfTest, anchor)
        .install_verified(&options, verified)
        .map_err(|error| SetupFailure::plain(format!("Не удалось обновить WinDivert: {error}")))?;
    Ok(())
}

/// Copies shipped configuration documents only where none exist yet.
fn fill_missing_configs(
    payload_dir: &Path,
    data_root: &Path,
    created: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), SetupFailure> {
    if !data_root.is_dir() {
        return Ok(());
    }
    for name in CONFIG_FILES {
        let destination = data_root.join(name);
        if read_optional_file(&destination)?.is_some() {
            continue;
        }
        let source = payload_dir.join(name);
        let bytes = fs::read(&source).map_err(|error| copy_error(&source, &error))?;
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                read_optional_file(&destination)?;
                continue;
            }
            Err(error) => return Err(copy_error(&destination, &error)),
        };
        created.push((destination.clone(), bytes.clone()));
        use std::io::Write;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| copy_error(&destination, &error))?;
    }
    Ok(())
}

fn run_install_command(
    cli: &Path,
    windivert_package: &Path,
    windivert_verifier: &Path,
    working_directory: &Path,
) -> Result<(), SetupFailure> {
    let status = Command::new(cli)
        .arg("install")
        .current_dir(working_directory)
        .env("ADPI_WINDIVERT_PACKAGE", windivert_package)
        .env("ADPI_WINDIVERT_VERIFIER", windivert_verifier)
        .status()
        .map_err(|error| {
            SetupFailure::plain(format!("Не удалось запустить {}: {error}", cli.display()))
        })?;
    if !status.success() {
        return Err(SetupFailure::plain(
            "Установка службы не удалась. Подробности выше.".to_owned(),
        ));
    }
    Ok(())
}

/// Rewords a post-install staging failure: the service is already in place,
/// so rerunning the setup takes the reinstall path and finishes the job.
fn after_install_error(error: SetupFailure) -> SetupFailure {
    SetupFailure::plain(format!(
        "Служба AdaptiveDPI уже установлена, но файлы установщика не удалось разложить: {error}. Запустите установку ещё раз, чтобы завершить."
    ))
}

fn run_cli(cli: &Path, args: &[&str]) -> Result<(), SetupFailure> {
    let status = Command::new(cli).args(args).status().map_err(|error| {
        SetupFailure::plain(format!("Не удалось запустить {}: {error}", cli.display()))
    })?;
    if !status.success() {
        return Err(SetupFailure::plain(format!(
            "Команда {} {} завершилась с ошибкой ({status}).",
            cli.display(),
            args.join(" ")
        )));
    }
    Ok(())
}

/// Keeps an existing legacy updater record consistent with the installer record.
fn synchronize_legacy_version(root: &Path) -> Result<(), SetupFailure> {
    let path = root.join(INSTALL_RECORD);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(copy_error(&path, &error)),
    };
    let mut state: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        SetupFailure::plain(format!("Некорректная запись {}: {error}", path.display()))
    })?;
    let object = state
        .as_object_mut()
        .filter(|object| {
            object
                .get("version")
                .and_then(|value| value.as_str())
                .is_some()
                && object.get("channel").and_then(|value| value.as_str()) == Some("stable")
                && object.len() == 2
        })
        .ok_or_else(|| SetupFailure::plain(format!("Некорректная запись {}.", path.display())))?;
    object.insert(
        "version".to_owned(),
        serde_json::Value::String(env!("CARGO_PKG_VERSION").to_owned()),
    );
    let temporary = root.join("install.json.setup-tmp");
    if let Ok(metadata) = fs::symlink_metadata(&temporary) {
        if metadata.is_file() && !is_reparse_point(&metadata) {
            let _ = fs::remove_file(&temporary);
        }
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| copy_error(&temporary, &error))?;
    use std::io::Write;
    let result = file
        .write_all(state.to_string().as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(copy_error(&temporary, &error));
    }
    if let Err(error) = fs::rename(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(copy_error(&path, &error));
    }
    Ok(())
}

/// Polls the service until the bypass pipeline is attached or the budget ends.
fn wait_for_pipeline(cli: &Path) -> Result<bool, SetupFailure> {
    wait_for_version(cli, env!("CARGO_PKG_VERSION"))
}

fn wait_for_version(cli: &Path, version: &str) -> Result<bool, SetupFailure> {
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if status_document(cli, deadline).is_some_and(|document| {
            serde_json::from_str::<adpi_ipc::readiness::ServiceReadiness>(&document)
                .is_ok_and(|status| status.is_deployment_ready(version))
        }) && Instant::now() < deadline
        {
            return Ok(true);
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    println!("Служба запущена, но обход пока не подключился.");
    Ok(false)
}

fn front_end_launch_exe(service_dir: &Path, setup_exe: &Path) -> PathBuf {
    let candidate = service_dir.join(GUI_EXE);
    if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.is_file() && !is_reparse_point(&meta))
    {
        candidate
    } else {
        setup_exe.to_path_buf()
    }
}

fn validate_gui_launch_target(gui_exe: &Path) -> Result<(), String> {
    if !gui_exe.is_absolute() {
        return Err("path must be absolute".to_owned());
    }
    let text = gui_exe.to_string_lossy();
    if text.contains('\0') {
        return Err("path contains NUL".to_owned());
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/') {
        return Err("UNC or extended path prefixes are not allowed".to_owned());
    }
    let is_gui_name = gui_exe
        .file_name()
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(GUI_EXE));
    if !is_gui_name {
        return Err("target is not adpi-gui.exe".to_owned());
    }
    let meta = fs::symlink_metadata(gui_exe).map_err(|err| format!("stat failed: {err}"))?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err("target is not a regular file".to_owned());
    }
    Ok(())
}

/// Launches `adpi-gui.exe` via Windows Explorer so it runs de-elevated (Medium Integrity)
/// in the interactive user's session even though `adpi-setup.exe` is elevated.
///
/// Returns `true` only when `explorer.exe` was spawned successfully.
fn launch_gui_non_elevated(gui_exe: &Path) -> bool {
    if validate_gui_launch_target(gui_exe).is_err() {
        return false;
    }
    #[cfg(windows)]
    {
        let Ok(sys) = adpi_win::installer_windows::system_powershell() else {
            println!("Не удалось автоматически открыть окно AdaptiveDPI; запустите ярлык на рабочем столе.");
            return false;
        };
        let explorer = sys.windows_directory.join("explorer.exe");
        let valid_explorer = fs::symlink_metadata(&explorer)
            .is_ok_and(|meta| meta.is_file() && !is_reparse_point(&meta));
        if !valid_explorer {
            println!("Не удалось автоматически открыть окно AdaptiveDPI; запустите ярлык на рабочем столе.");
            return false;
        }
        if Command::new(explorer)
            .arg(gui_exe)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            true
        } else {
            println!("Не удалось автоматически открыть окно AdaptiveDPI; запустите ярлык на рабочем столе.");
            false
        }
    }
    #[cfg(not(windows))]
    {
        let _ = gui_exe;
        false
    }
}

fn register_front_end(
    install_root: &Path,
    setup_exe: &Path,
    launch_exe: &Path,
) -> Result<(), SetupFailure> {
    let start_menu = shortcuts::start_menu_dir()?;
    shortcuts::create_shortcuts(&start_menu, launch_exe, setup_exe)?;
    shortcuts::create_desktop_shortcut(launch_exe)?;
    shortcuts::create_root_uninstall_shortcut(install_root, setup_exe)?;
    shortcuts::register_uninstall(setup_exe, env!("CARGO_PKG_VERSION"))
}

fn print_summary(attached: bool) {
    if attached {
        println!("Готово. Служба запущена, обход включён.");
        println!("Перезапустите браузер и Discord, чтобы изменения заработали.");
    } else {
        println!("Установка завершена, но обход ещё не подключился.");
        println!("Откройте «AdaptiveDPI» на рабочем столе или в меню Пуск и посмотрите статус.");
    }
}

#[cfg(test)]
mod tests {
    use adpi_win::service_manager::ServiceStartMode::{DelayedAuto, Demand};
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;

    use super::{
        cleanup_leftover_staging, ensure_no_pending_update, ensure_service_stopped_with,
        fill_missing_configs, is_reparse_point, replace_root_binary, stage_payload,
        stage_setup_copy, stage_setup_copy_with, CONFIG_FILES, STAGING_DIR,
    };
    use crate::{SetupFailure, CLI_EXE, SETUP_EXE};

    #[test]
    fn fresh_install_checks_demand_after_start() {
        super::start_and_check_mode(None, || Ok(()), || Ok(Demand))
            .expect("fresh install starts on demand");
        let started = Cell::new(false);
        let result = super::start_and_check_mode(
            None,
            || {
                started.set(true);
                Ok(())
            },
            || {
                assert!(started.get());
                Ok(DelayedAuto)
            },
        );
        let error = result.expect_err("fresh install must require demand start");
        assert!(error.to_string().contains("demand"));
        assert!(error.to_string().contains("delayed_auto"));
    }

    #[test]
    fn reinstall_checks_both_autostart_choices_after_start() {
        for (previous, changed) in [(DelayedAuto, Demand), (Demand, DelayedAuto)] {
            super::start_and_check_mode(Some(previous), || Ok(()), || Ok(previous))
                .expect("start preserved the registered mode");
            let result = super::start_and_check_mode(Some(previous), || Ok(()), || Ok(changed));
            result.expect_err("start changed the owner's choice");
        }
    }

    #[test]
    fn start_requires_a_successful_scm_readback() {
        let result = super::start_and_check_mode(
            Some(DelayedAuto),
            || Ok(()),
            || Err(SetupFailure::plain("SCM unavailable")),
        );
        assert_eq!(result.unwrap_err().to_string(), "SCM unavailable");
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("adpi-setup-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn shipped_configs_never_overwrite_user_files() {
        let payload = scratch("payload");
        let data = scratch("data");
        for name in CONFIG_FILES {
            fs::write(payload.join(name), format!("shipped {name}")).expect("shipped config");
        }
        fs::write(data.join("service.toml"), "user service").expect("user config");
        fill_missing_configs(&payload, &data, &mut Vec::new()).expect("fills");
        assert_eq!(
            fs::read_to_string(data.join("service.toml")).expect("read"),
            "user service"
        );
        assert_eq!(
            fs::read_to_string(data.join("domains.toml")).expect("read"),
            "shipped domains.toml"
        );
        let _ = fs::remove_dir_all(&payload);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn a_missing_data_root_is_left_for_the_installer() {
        let payload = scratch("payload-absent");
        let data =
            std::env::temp_dir().join(format!("adpi-setup-test-{}-absent", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fill_missing_configs(&payload, &data, &mut Vec::new()).expect("no-op");
        assert!(!data.exists());
        let _ = fs::remove_dir_all(&payload);
    }

    #[test]
    fn setup_copy_stages_from_a_source_outside_the_destination() {
        let source_dir = scratch("setup-source");
        let root = scratch("setup-root");
        let source = source_dir.join("downloaded-setup.exe");
        fs::write(&source, b"new setup bytes").expect("source");
        let staged = stage_setup_copy(&source, &root).expect("stages");
        assert_eq!(staged, root.join(SETUP_EXE));
        assert_eq!(fs::read(&staged).expect("read"), b"new setup bytes");
        fs::write(&source, b"newer setup bytes").expect("source");
        stage_setup_copy(&source, &root).expect("replaces");
        assert_eq!(fs::read(&staged).expect("read"), b"newer setup bytes");
        let _ = fs::remove_dir_all(&source_dir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn setup_rejects_an_update_interrupted_before_its_file_backup() {
        let root = scratch("update-lifecycle");
        ensure_no_pending_update(&root).expect("clean root");
        let marker = root.join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        fs::write(&marker, b"unfinished lifecycle").expect("durable journal");

        let error = ensure_no_pending_update(&root).expect_err("reinstall must refuse");
        assert!(error
            .to_string()
            .contains(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE));
        assert_eq!(
            fs::read(&marker).expect("journal retained"),
            b"unfinished lifecycle"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_service_stopped_does_not_treat_unknown_state_as_stopped() {
        let called = std::cell::Cell::new(false);
        let err = ensure_service_stopped_with(None, || {
            called.set(true);
            Err(SetupFailure::plain("stop failed"))
        })
        .expect_err("unknown state must attempt stop and propagate failure");
        assert!(called.get());
        assert!(err.to_string().contains("stop failed"));

        ensure_service_stopped_with(Some("stopped"), || {
            panic!("stopped must not invoke stop_fn");
        })
        .expect("stopped is ok");
        ensure_service_stopped_with(Some("not_installed"), || {
            panic!("not_installed must not invoke stop_fn");
        })
        .expect("not_installed is ok");
    }

    #[test]
    fn replace_root_binary_updates_cli_and_service() {
        let payload = scratch("replace-payload");
        let root = scratch("replace-root");
        fs::write(payload.join(CLI_EXE), b"new-cli").expect("payload cli");
        fs::write(root.join(CLI_EXE), b"old-cli").expect("old cli");
        replace_root_binary(&payload, &root, CLI_EXE).expect("replaces cli");
        assert_eq!(fs::read(root.join(CLI_EXE)).expect("read"), b"new-cli");
        let _ = fs::remove_dir_all(&payload);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn setup_copy_falls_back_to_old_rename_aside_when_direct_replace_fails() {
        let source_dir = scratch("setup-rename-aside-source");
        let root = scratch("setup-rename-aside-root");
        let source = source_dir.join("downloaded-setup.exe");
        let destination = root.join(SETUP_EXE);
        fs::write(&destination, b"old setup bytes").expect("existing destination");
        fs::write(&source, b"new setup bytes").expect("new source");

        let mut calls = Vec::new();
        let mut simulated_first_failure = false;
        let staged = stage_setup_copy_with(&source, &root, |from, to| {
            calls.push((from.to_path_buf(), to.to_path_buf()));
            if !simulated_first_failure {
                simulated_first_failure = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated locked executable",
                ));
            }
            fs::rename(from, to)
        })
        .expect("rename-aside fallback succeeds");

        assert_eq!(staged, destination);
        assert_eq!(fs::read(&destination).expect("read"), b"new setup bytes");
        assert_eq!(calls.len(), 3);
        let staging_name = calls[0].0.file_name().unwrap().to_string_lossy();
        let old_name = calls[1].1.file_name().unwrap().to_string_lossy();
        let pid_prefix = format!("-{}-", std::process::id());
        assert!(staging_name.starts_with(&format!("{SETUP_EXE}.new{pid_prefix}")));
        assert!(old_name.starts_with(&format!("{SETUP_EXE}.old{pid_prefix}")));
        assert_eq!(calls[0].1, destination);
        assert_eq!(calls[1].0, destination);
        assert_eq!(calls[2].0, calls[0].0);
        assert_eq!(calls[2].1, destination);
        assert!(!calls[0].0.exists());
        assert!(!calls[1].1.exists());

        let _ = fs::remove_dir_all(&source_dir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_leftover_staging_removes_dir_and_skips_non_dir_or_reparse() {
        let program_files = scratch("cleanup-staging-dir");
        let staging = program_files.join(STAGING_DIR);
        fs::create_dir_all(&staging).expect("staging dir");
        fs::write(staging.join("stale.txt"), b"stale").expect("stale file");
        cleanup_leftover_staging(&program_files);
        assert!(!staging.exists(), "regular staging directory is removed");

        fs::write(&staging, b"not a directory").expect("regular file");
        cleanup_leftover_staging(&program_files);
        assert!(staging.is_file(), "regular file is not removed");
        fs::remove_file(&staging).expect("remove file");

        #[cfg(windows)]
        {
            let target = scratch("cleanup-staging-target");
            fs::write(target.join("keep.txt"), b"keep").expect("target file");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&staging)
                .arg(&target)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "junction created");

            cleanup_leftover_staging(&program_files);
            assert!(
                fs::symlink_metadata(&staging).is_ok(),
                "junction must not be removed"
            );
            assert_eq!(
                fs::read(target.join("keep.txt")).expect("target intact"),
                b"keep"
            );
            let _ = fs::remove_dir(&staging);
            let _ = fs::remove_dir_all(&target);
        }

        let _ = fs::remove_dir_all(&program_files);
    }

    #[test]
    fn stage_payload_rejects_reparse_point_without_removing_target() {
        let payload = scratch("stage-reparse-payload");
        let regular_dir = scratch("stage-reparse-regular");
        assert!(
            !is_reparse_point(&fs::symlink_metadata(&regular_dir).expect("regular dir metadata")),
            "regular directory must not be flagged as a reparse point"
        );

        #[cfg(windows)]
        {
            let root = scratch("stage-reparse-root");
            let staging = root.join(STAGING_DIR);
            let target = scratch("stage-reparse-target");
            fs::write(target.join("keep.txt"), b"keep").expect("target file");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&staging)
                .arg(&target)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "junction created");

            let meta = fs::symlink_metadata(&staging).expect("junction metadata");
            assert!(
                is_reparse_point(&meta),
                "junction must be detected as a reparse point"
            );

            let err = stage_payload(&payload, &staging)
                .expect_err("stage_payload must reject a reparse point");
            assert!(err.to_string().contains("reparse point"));
            assert!(
                fs::symlink_metadata(&staging).is_ok(),
                "junction must not be removed"
            );
            assert_eq!(
                fs::read(target.join("keep.txt")).expect("target intact"),
                b"keep"
            );

            let _ = fs::remove_dir(&staging);
            let _ = fs::remove_dir_all(&target);
            let _ = fs::remove_dir_all(&root);
        }

        let _ = fs::remove_dir_all(&regular_dir);
        let _ = fs::remove_dir_all(&payload);
    }

    #[test]
    fn front_end_launch_exe_prefers_gui_binary_and_falls_back_to_setup() {
        let root = scratch("front-end-launch");
        let service = root.join("service");
        fs::create_dir_all(&service).expect("service dir");
        let setup_exe = root.join(crate::SETUP_EXE);
        fs::write(&setup_exe, b"setup").expect("setup stub");

        assert_eq!(
            super::front_end_launch_exe(&service, &setup_exe),
            setup_exe,
            "must fall back to setup when adpi-gui.exe is absent"
        );

        let gui_exe = service.join(crate::GUI_EXE);
        fs::write(&gui_exe, b"gui").expect("gui stub");
        assert_eq!(super::front_end_launch_exe(&service, &setup_exe), gui_exe);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_package_replaces_existing_gui_binary() {
        let root = scratch("copy-package-gui");
        let payload = root.join("payload");
        let service = root.join("service");
        fs::create_dir_all(&payload).expect("payload dir");
        fs::create_dir_all(&service).expect("service dir");
        fs::write(payload.join(crate::GUI_EXE), b"new-gui").expect("new gui");
        fs::write(service.join(crate::GUI_EXE), b"old-gui").expect("old gui");

        super::copy_package(&payload, &service).expect("copy_package succeeds");
        assert_eq!(
            fs::read(service.join(crate::GUI_EXE)).expect("read gui"),
            b"new-gui"
        );
        assert!(
            !service
                .read_dir()
                .expect("read service dir")
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(".new-")),
            "no leftover .new-* staging file"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_package_replaces_existing_cli_binary() {
        let root = scratch("copy-package-cli");
        let payload = root.join("payload");
        let service = root.join("service");
        fs::create_dir_all(&payload).expect("payload dir");
        fs::create_dir_all(&service).expect("service dir");
        fs::write(payload.join(crate::CLI_EXE), b"new-cli").expect("new cli");
        fs::write(service.join(crate::CLI_EXE), b"old-cli").expect("old cli");

        super::copy_package(&payload, &service).expect("copy_package succeeds");
        assert_eq!(
            fs::read(service.join(crate::CLI_EXE)).expect("read cli"),
            b"new-cli"
        );
        assert!(
            !service
                .read_dir()
                .expect("read service dir")
                .flatten()
                .any(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.contains(".new-") || name.contains(".old-")
                }),
            "no leftover staging or backup files"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn next_temp_suffix_is_monotonic() {
        let a = super::next_temp_suffix();
        let b = super::next_temp_suffix();
        assert_ne!(a, b);
    }

    #[test]
    fn synchronize_legacy_version_cleans_stale_tmp_and_updates_record() {
        let root = scratch("sync-legacy-version");
        fs::create_dir_all(&root).expect("root dir");
        let record = root.join(super::INSTALL_RECORD);
        fs::write(
            &record,
            r#"{"version":"0.0.1","channel":"stable"}"#,
        )
        .expect("write record");
        let stale_tmp = root.join("install.json.setup-tmp");
        fs::write(&stale_tmp, b"stale").expect("write stale tmp");

        super::synchronize_legacy_version(&root).expect("synchronize_legacy_version succeeds");
        assert!(!stale_tmp.exists(), "stale setup-tmp must be removed");
        let updated: serde_json::Value =
            serde_json::from_slice(&fs::read(&record).expect("read record")).expect("parse json");
        assert_eq!(
            updated.get("version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_gui_launch_target_rejects_non_gui_relative_and_missing() {
        assert!(super::validate_gui_launch_target(std::path::Path::new("adpi-gui.exe")).is_err());

        let root = scratch("validate-gui");
        let setup_exe = root.join(crate::SETUP_EXE);
        fs::write(&setup_exe, b"setup").expect("setup stub");
        assert!(super::validate_gui_launch_target(&setup_exe).is_err());
        assert!(super::validate_gui_launch_target(&root.join(crate::GUI_EXE)).is_err());

        let gui_exe = root.join(crate::GUI_EXE);
        fs::write(&gui_exe, b"gui").expect("gui stub");
        assert!(super::validate_gui_launch_target(&gui_exe).is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_package_skips_and_removes_installer_only_files() {
        let root = scratch("copy-package-clean");
        let payload = root.join("payload");
        let service = root.join("service");
        fs::create_dir_all(&payload).expect("payload dir");
        fs::create_dir_all(&service).expect("service dir");

        for name in [
            crate::CLI_EXE,
            crate::GUI_EXE,
            "service.toml",
            "LICENSE",
            crate::SERVICE_EXE,
            super::WINDIVERT_PACKAGE,
            "SHA256SUMS.txt",
            "README.setup.txt",
        ] {
            fs::write(payload.join(name), b"payload").expect("write payload");
        }
        for stale in super::INSTALLER_ONLY_FILES {
            fs::write(service.join(stale), b"stale").expect("write stale");
        }

        super::copy_package(&payload, &service).expect("copy_package succeeds");
        for kept in [crate::CLI_EXE, crate::GUI_EXE, "service.toml", "LICENSE"] {
            assert!(service.join(kept).is_file(), "runtime file missing: {kept}");
        }
        for skipped in super::INSTALLER_ONLY_FILES {
            assert!(
                !service.join(skipped).exists(),
                "installer-only file remained: {skipped}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
