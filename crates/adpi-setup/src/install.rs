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
use std::time::{Duration, Instant};

use adpi_win::installer_windows::{
    create_secured_directory, schedule_delete_on_reboot, set_dacl_sddl, INSTALL_ROOT_SDDL,
};
use adpi_win::service_manager_windows::WindowsScm;
use adpi_win::{Scm, ServiceControlError, ServiceState};

use crate::payload::{embedded_payload, extract_and_verify, TempPayload};
use crate::shortcuts;
use crate::status::{pipeline_attached, service_state};
use crate::{data_root, install_root, service_dir, SetupFailure, CLI_EXE, SETUP_EXE};

/// Configuration documents the installer copies into the data root.
const CONFIG_FILES: [&str; 3] = ["service.toml", "domains.toml", "strategies.toml"];
/// Official WinDivert archive inside the payload.
const WINDIVERT_PACKAGE: &str = "WinDivert-2.2.2-A.zip";
/// Verifier script inside the payload.
const WINDIVERT_VERIFIER: &str = "verify-windivert-package.ps1";
/// Service binary inside the payload and the install root.
const SERVICE_BINARY: &str = "adpi-service.exe";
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
const STAGING_DIR: &str = ".adpi-setup-staging";

/// Installs or refreshes AdaptiveDPI.
pub fn run_install() -> Result<(), SetupFailure> {
    let payload = extract_and_verify(embedded_payload())?;
    let install_root = install_root()?;
    let service_dir = service_dir()?;
    let data_root = data_root()?;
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
        )
    } else {
        fresh_install(&payload, &running_exe, &install_root, &service_dir)
    }
}

fn fresh_install(
    payload: &TempPayload,
    running_exe: &Path,
    install_root: &Path,
    service_dir: &Path,
) -> Result<(), SetupFailure> {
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
    run_cli(&cli, &["start"])?;
    let attached = wait_for_pipeline(&cli)?;
    register_front_end(&setup_exe)?;
    print_summary(attached);
    Ok(())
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
        Ok(_) => fs::remove_dir_all(staging).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось удалить прошлую временную папку {}: {error}",
                staging.display()
            ))
        })?,
    }
    create_secured_directory(staging, INSTALL_ROOT_SDDL).map_err(secured_error)?;
    copy_package(payload_dir, staging)
}

fn reinstall(
    payload: &TempPayload,
    running_exe: &Path,
    install_root: &Path,
    service_dir: &Path,
    data_root: &Path,
) -> Result<(), SetupFailure> {
    // The service must be down before any file is replaced; a failed stop is a
    // plain error, not a silent replacement under a running image.
    ensure_service_stopped(service_dir, payload.dir())?;
    prepare_directory(install_root)?;
    prepare_directory(service_dir)?;
    copy_package(payload.dir(), service_dir)?;
    replace_service_binary(payload.dir(), install_root)?;
    let setup_exe = stage_setup_copy(running_exe, install_root)?;
    // Existing user configuration is never overwritten; only missing shipped
    // documents are filled in.
    fill_missing_configs(payload.dir(), data_root)?;
    if scm_state_name().as_deref() == Some("not_installed") {
        return Err(SetupFailure::plain(
            "Служба AdaptiveDPI не зарегистрирована, хотя файлы установки остались. Удалите AdaptiveDPI через «Параметры → Приложения» и запустите установку снова."
                .to_owned(),
        ));
    }
    let cli = service_dir.join(CLI_EXE);
    run_cli(&cli, &["start"])?;
    let attached = wait_for_pipeline(&cli)?;
    register_front_end(&setup_exe)?;
    print_summary(attached);
    Ok(())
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
    let state = capture_status(&probe)
        .and_then(|document| service_state(&document))
        .or_else(scm_state_name);
    let Some(state) = state else {
        return Ok(());
    };
    if state == "stopped" || state == "not_installed" {
        return Ok(());
    }
    println!("Останавливаю службу AdaptiveDPI...");
    run_cli(&probe, &["stop"]).map_err(|_| {
        SetupFailure::plain(
            "Не удалось остановить службу AdaptiveDPI. Закройте окно AdaptiveDPI и повторите установку."
                .to_owned(),
        )
    })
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

/// Copies every flat payload file into the protected package directory.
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
        let destination = service_dir.join(entry.file_name());
        fs::copy(&source, &destination).map_err(|error| copy_error(&destination, &error))?;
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

/// Copies the running setup next to the service with rename-on-replace.
///
/// A running `adpi-setup.exe` (the installed copy or an open status window)
/// cannot be overwritten, but it can be renamed; the new copy then takes the
/// old name and the renamed file is deleted on the next reboot.
fn stage_setup_copy(source: &Path, install_root: &Path) -> Result<PathBuf, SetupFailure> {
    let destination = install_root.join(SETUP_EXE);
    let staging = install_root.join(format!("{SETUP_EXE}.new"));
    fs::copy(source, &staging).map_err(|error| setup_copy_error(&destination, &error))?;
    match fs::rename(&staging, &destination) {
        Ok(()) => Ok(destination),
        Err(rename_error) => {
            if !destination.exists() {
                let _ = fs::remove_file(&staging);
                return Err(setup_copy_error(&destination, &rename_error));
            }
            let old = install_root.join(format!("{SETUP_EXE}.old-{}", std::process::id()));
            fs::rename(&destination, &old).map_err(|error| {
                let _ = fs::remove_file(&staging);
                setup_copy_error(&destination, &error)
            })?;
            if let Err(error) = fs::rename(&staging, &destination) {
                let _ = fs::rename(&old, &destination);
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

/// Replaces the installed service binary, keeping the old one until the new
/// one is in place.
fn replace_service_binary(payload_dir: &Path, install_root: &Path) -> Result<(), SetupFailure> {
    let source = payload_dir.join(SERVICE_BINARY);
    if !source.is_file() {
        return Err(SetupFailure::plain(format!(
            "В payload нет {SERVICE_BINARY}."
        )));
    }
    let destination = install_root.join(SERVICE_BINARY);
    let staging = install_root.join(format!("{SERVICE_BINARY}.new"));
    fs::copy(&source, &staging).map_err(|error| copy_error(&staging, &error))?;
    let old = install_root.join(format!("{SERVICE_BINARY}.old-{}", std::process::id()));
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
            println!("Старый файл службы останется до перезагрузки: {error}");
        }
    }
    Ok(())
}

/// Copies shipped configuration documents only where none exist yet.
fn fill_missing_configs(payload_dir: &Path, data_root: &Path) -> Result<(), SetupFailure> {
    if !data_root.is_dir() {
        return Ok(());
    }
    for name in CONFIG_FILES {
        let destination = data_root.join(name);
        if destination.exists() {
            continue;
        }
        let source = payload_dir.join(name);
        fs::copy(&source, &destination).map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось скопировать конфигурацию {}: {error}",
                destination.display()
            ))
        })?;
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

fn capture_status(cli: &Path) -> Option<String> {
    let output = Command::new(cli).args(["status", "--json"]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Polls the service until the bypass pipeline is attached or the budget ends.
fn wait_for_pipeline(cli: &Path) -> Result<bool, SetupFailure> {
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if capture_status(cli).is_some_and(|document| pipeline_attached(&document)) {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            println!("Служба запущена, но обход пока не подключился.");
            return Ok(false);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn register_front_end(setup_exe: &Path) -> Result<(), SetupFailure> {
    let start_menu = shortcuts::start_menu_dir()?;
    shortcuts::create_shortcuts(&start_menu, setup_exe)?;
    shortcuts::create_desktop_shortcut(setup_exe)?;
    shortcuts::register_uninstall(setup_exe, env!("CARGO_PKG_VERSION"))
}

fn print_summary(attached: bool) {
    if attached {
        println!("Готово. Служба запущена, обход включён.");
        println!("Перезапустите браузер и Discord, чтобы изменения заработали.");
    } else {
        println!("Установка завершена, но обход ещё не подключился.");
        println!("Откройте «AdaptiveDPI» в меню Пуск и посмотрите статус.");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::{fill_missing_configs, stage_setup_copy, CONFIG_FILES};
    use crate::SETUP_EXE;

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
        fill_missing_configs(&payload, &data).expect("fills");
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
        fill_missing_configs(&payload, &data).expect("no-op");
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
}
