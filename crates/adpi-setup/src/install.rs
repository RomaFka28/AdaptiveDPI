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
    create_secured_directory, pinned_windivert_trust_anchor, read_windivert_record,
    schedule_delete_on_reboot, set_dacl_sddl, uninstall_windivert, LoaderWindivertSelfTest,
    ScriptWindivertVerifier, WindivertInstallOptions, WindivertInstaller, WindivertPackageVerifier,
    INSTALL_ROOT_SDDL, WINDIVERT_INSTALL_ROOT_FILE_NAMES, WINDIVERT_RECORD_FILE,
};
use adpi_win::service_manager_windows::WindowsScm;
use adpi_win::{Scm, ServiceControlError, ServiceState};

use crate::payload::{embedded_payload, extract_and_verify_in, TempPayload};
use crate::shortcuts;
use crate::status::{pipeline_attached, service_state};
use crate::{data_root, install_root, service_dir, SetupFailure, CLI_EXE, SERVICE_EXE, SETUP_EXE};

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
pub fn run_install() -> Result<(), SetupFailure> {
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
    copy_package(payload_dir, staging)
}

fn reinstall(
    payload: &TempPayload,
    running_exe: &Path,
    install_root: &Path,
    service_dir: &Path,
    data_root: &Path,
) -> Result<(), SetupFailure> {
    if let Some(program_files) = install_root.parent() {
        cleanup_leftover_staging(program_files);
    }
    // The service must be down before any file is replaced; a failed stop is a
    // plain error, not a silent replacement under a running image.
    ensure_service_stopped(service_dir, payload.dir())?;
    if scm_state_name().as_deref() == Some("not_installed") {
        return Err(SetupFailure::plain(
            "Служба AdaptiveDPI не зарегистрирована, хотя файлы установки остались. Удалите AdaptiveDPI через «Параметры → Приложения» и запустите установку снова."
                .to_owned(),
        ));
    }
    prepare_directory(install_root)?;
    prepare_directory(service_dir)?;
    copy_package(payload.dir(), service_dir)?;
    replace_root_binary(payload.dir(), install_root, SERVICE_EXE)?;
    replace_root_binary(payload.dir(), install_root, CLI_EXE)?;
    refresh_windivert_on_reinstall(payload.dir(), install_root, data_root)?;
    let setup_exe = stage_setup_copy(running_exe, install_root)?;
    // Existing user configuration is never overwritten; only missing shipped
    // documents are filled in.
    fill_missing_configs(payload.dir(), data_root)?;
    let record_path = data_root.join(INSTALL_RECORD);
    adpi_win::installer::update_install_record_version(&record_path, env!("CARGO_PKG_VERSION"))
        .map_err(|error| {
            SetupFailure::plain(format!(
                "Не удалось обновить версию в {}: {error}",
                record_path.display()
            ))
        })?;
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
    let staging = install_root.join(format!("{SETUP_EXE}.new"));
    fs::copy(source, &staging).map_err(|error| setup_copy_error(&destination, &error))?;
    match rename_fn(&staging, &destination) {
        Ok(()) => Ok(destination),
        Err(rename_error) => {
            if !destination.exists() {
                let _ = fs::remove_file(&staging);
                return Err(setup_copy_error(&destination, &rename_error));
            }
            let old = install_root.join(format!("{SETUP_EXE}.old-{}", std::process::id()));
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
    let staging = dest_dir.join(format!("{binary_name}.new"));
    fs::copy(&source, &staging).map_err(|error| copy_error(&staging, &error))?;
    let old = dest_dir.join(format!("{binary_name}.old-{}", std::process::id()));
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

    use super::{
        cleanup_leftover_staging, ensure_service_stopped_with, fill_missing_configs,
        is_reparse_point, replace_root_binary, stage_payload, stage_setup_copy,
        stage_setup_copy_with, CONFIG_FILES, STAGING_DIR,
    };
    use crate::{SetupFailure, CLI_EXE, SETUP_EXE};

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

        let expected_staging = root.join(format!("{SETUP_EXE}.new"));
        let expected_old = root.join(format!("{SETUP_EXE}.old-{}", std::process::id()));
        assert_eq!(staged, destination);
        assert_eq!(fs::read(&destination).expect("read"), b"new setup bytes");
        assert_eq!(
            calls,
            vec![
                (expected_staging.clone(), destination.clone()),
                (destination.clone(), expected_old.clone()),
                (expected_staging.clone(), destination),
            ]
        );
        assert!(!expected_staging.exists());
        assert!(!expected_old.exists());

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
}
