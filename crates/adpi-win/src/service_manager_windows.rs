//! Windows-реализация порта [`Scm`] поверх локального SCM.
//!
//! Каждая операция открывает короткоживущий handle менеджера служб и службы:
//! `ServiceManager` владеет raw handle и поэтому не является `Send + Sync`,
//! тогда как порт требует разделяемый backend. Handle закрываются сразу после
//! вызова, SCM-соединение между операциями не удерживается.
//!
//! Права минимальны: query, start, stop и delete открывают SCM только с
//! `SC_MANAGER_CONNECT`, а `SC_MANAGER_CREATE_SERVICE` запрашивает лишь
//! [`Scm::create`]. Поэтому `status` под обычным пользователем не превращается
//! в отказ доступа. Регистрацию службы выполняет установщик; тесты этого
//! модуля вызывают только чистые функции и никогда не создают службу.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::Duration;

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceFailureActions,
    ServiceFailureResetPeriod,
};
use windows_service::service_manager::ServiceManager;
use windows_service::Error as ScmError;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE,
};
use windows_sys::Win32::System::Console::{
    FillConsoleOutputAttribute, FillConsoleOutputCharacterW, GetConsoleScreenBufferInfo,
    GetStdHandle, SetConsoleCursorPosition, CONSOLE_SCREEN_BUFFER_INFO, COORD, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, QueryServiceConfig2W, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_NO_CHANGE,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::service::SERVICE_NAME;
use crate::service_manager::{Scm, ServiceControlError, ServiceStartMode, ServiceState};

pub use windows_service::service::{
    ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState as ScmServiceState,
    ServiceType,
};
pub use windows_service::service_manager::ServiceManagerAccess;

/// Назначение менеджера SCM, от которого зависят запрашиваемые права.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagerScope {
    /// Чтение состояния и управление уже установленной службой.
    Existing,
    /// Регистрация новой службы.
    Create,
}

/// Возвращает права менеджера SCM для указанного назначения.
///
/// `SC_MANAGER_CREATE_SERVICE` запрашивается только для
/// [`ManagerScope::Create`], поэтому query/start/stop/delete и проверка
/// доступности SCM остаются доступны без прав администратора.
#[must_use]
pub const fn manager_access(scope: ManagerScope) -> ServiceManagerAccess {
    match scope {
        ManagerScope::Existing => ServiceManagerAccess::CONNECT,
        ManagerScope::Create => {
            ServiceManagerAccess::CONNECT.union(ServiceManagerAccess::CREATE_SERVICE)
        }
    }
}

/// Права handle-а службы, который возвращает [`Scm::create`].
const SERVICE_ACCESS: ServiceAccess = ServiceAccess::QUERY_STATUS
    .union(ServiceAccess::QUERY_CONFIG)
    .union(ServiceAccess::CHANGE_CONFIG)
    .union(ServiceAccess::START)
    .union(ServiceAccess::STOP)
    .union(ServiceAccess::DELETE);

/// Действия для новой регистрации с пустыми настройками SCM. Сохраняем
/// внешнюю политику, включая явный запрет перезапуска. Флаг обработки
/// неаварийных отказов должен оставаться выключенным: при ошибке запуска
/// служба сообщает Stopped(1), при Stop, Shutdown и обслуживании — Stopped(0).
#[must_use]
pub fn new_service_recovery(
    existing: &ServiceFailureActions,
    on_non_crash_failures: bool,
) -> Option<ServiceFailureActions> {
    if on_non_crash_failures
        || existing
            .actions
            .as_ref()
            .is_some_and(|actions| !actions.is_empty())
        || existing.command.is_some()
        || existing.reboot_msg.is_some()
        || existing.reset_period != ServiceFailureResetPeriod::After(Duration::ZERO)
    {
        return None;
    }

    // SCM repeats the last action for all subsequent failures.
    Some(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(60),
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO,
            },
        ]),
    })
}

/// Регистрация службы AdaptiveDPI для указанного исполняемого файла.
///
/// Служба работает в собственном процессе, запускается по требованию и не
/// устанавливает драйвер. `account_name = None` означает LocalSystem; путь
/// сохраняется ровно в том виде, в котором его передали.
#[must_use]
pub fn service_info(executable_path: &Path) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable_path.to_path_buf(),
        launch_arguments: Vec::new(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    }
}

/// Переводит состояние SCM в состояние control-plane.
///
/// [`ServiceState::NotInstalled`] сюда не входит: его выводит controller из
/// [`ServiceControlError::NotFound`], а не SCM. Pending-состояния сохраняют
/// направление перехода.
#[must_use]
pub fn map_service_state(state: ScmServiceState) -> ServiceState {
    match state {
        ScmServiceState::Stopped => ServiceState::Stopped,
        ScmServiceState::StartPending => ServiceState::StartPending,
        ScmServiceState::StopPending => ServiceState::StopPending,
        ScmServiceState::Running => ServiceState::Running,
        ScmServiceState::ContinuePending => ServiceState::ContinuePending,
        ScmServiceState::PausePending => ServiceState::PausePending,
        ScmServiceState::Paused => ServiceState::Paused,
    }
}

/// Backend [`Scm`] поверх локального Windows SCM.
///
/// Тип не хранит handle, поэтому остаётся `Send + Sync` и может жить в
/// разделяемом controller-е. Каждый вызов получает свежее состояние SCM, а не
/// кэш.
#[derive(Debug)]
pub struct WindowsScm;

impl WindowsScm {
    /// Проверяет, что локальный SCM доступен вызывающему.
    ///
    /// # Errors
    ///
    /// Возвращает [`ServiceControlError::Scm`], если `OpenSCManagerW` завершился
    /// ошибкой. Права `SC_MANAGER_CREATE_SERVICE` здесь не запрашиваются.
    pub fn new() -> Result<Self, ServiceControlError> {
        let _manager = manager(manager_access(ManagerScope::Existing))?;
        Ok(Self)
    }

    /// Reads the registered path for the AdaptiveDPI service without changing SCM.
    /// The installer registers a dedicated executable without command-line arguments.
    pub fn configured_executable(&self) -> Result<PathBuf, ServiceControlError> {
        let config = open_service(ServiceAccess::QUERY_CONFIG)?
            .query_config()
            .map_err(map_scm_error)?;
        let raw: Vec<u16> = config.executable_path.as_os_str().encode_wide().collect();
        let image = match raw.as_slice() {
            [34, image @ .., 34] => image,
            image => image,
        };
        if image.is_empty() || image.contains(&34) {
            return Err(ServiceControlError::InstallRecord(
                "unexpected service image command line".to_owned(),
            ));
        }
        Ok(PathBuf::from(OsString::from_wide(image)))
    }
}

// Installer records ownership only after create succeeds. Roll back using the
// original handle so that a replacement registration cannot be deleted.
fn finish_registration(
    existing: Result<(ServiceFailureActions, bool), ServiceControlError>,
    write: impl FnOnce(ServiceFailureActions) -> Result<(), ServiceControlError>,
    rollback: impl FnOnce() -> Result<(), ServiceControlError>,
) -> Result<(), ServiceControlError> {
    let result = existing.and_then(|(actions, non_crash)| {
        new_service_recovery(&actions, non_crash).map_or(Ok(()), write)
    });
    if let Err(error) = result {
        rollback().map_err(|cleanup| {
            ServiceControlError::Scm(format!(
                "service recovery configuration failed ({error}), deleting the new service failed ({cleanup})"
            ))
        })?;
        return Err(error);
    }
    Ok(())
}

impl Scm for WindowsScm {
    fn is_elevated(&self) -> Result<bool, ServiceControlError> {
        is_elevated()
    }

    fn query(&self) -> Result<ServiceState, ServiceControlError> {
        let status = open_service(ServiceAccess::QUERY_STATUS)?
            .query_status()
            .map_err(map_scm_error)?;
        Ok(map_service_state(status.current_state))
    }

    fn create(&self, executable_path: &Path) -> Result<(), ServiceControlError> {
        let manager = manager(manager_access(ManagerScope::Create))?;
        let service = manager
            .create_service(&service_info(executable_path), SERVICE_ACCESS)
            .map_err(map_scm_error)?;
        finish_registration(
            service
                .get_failure_actions()
                .and_then(|actions| {
                    service
                        .get_failure_actions_on_non_crash_failures()
                        .map(|flag| (actions, flag))
                })
                .map_err(map_scm_error),
            |policy| {
                service
                    .update_failure_actions(policy)
                    .map_err(map_scm_error)
            },
            || service.delete().map_err(map_scm_error),
        )
    }

    fn start(&self) -> Result<(), ServiceControlError> {
        open_service(ServiceAccess::START)?
            .start::<&OsStr>(&[])
            .map_err(map_scm_error)
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        open_service(ServiceAccess::STOP)?
            .stop()
            .map(|_status| ())
            .map_err(map_scm_error)
    }

    fn delete(&self) -> Result<(), ServiceControlError> {
        open_service(ServiceAccess::DELETE)?
            .delete()
            .map_err(map_scm_error)
    }
}

/// Открывает менеджер локального SCM с указанными правами.
fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, ServiceControlError> {
    ServiceManager::local_computer(None::<&str>, access).map_err(map_scm_error)
}

/// Открывает службу AdaptiveDPI с правами, нужными одной операции.
///
/// Менеджер закрывается сразу: handle службы живёт независимо от него.
fn open_service(access: ServiceAccess) -> Result<Service, ServiceControlError> {
    manager(manager_access(ManagerScope::Existing))?
        .open_service(SERVICE_NAME, access)
        .map_err(map_scm_error)
}

/// Reads the authoritative SCM mode without requesting write access.
pub fn service_start_mode() -> ServiceStartMode {
    match open_service(ServiceAccess::QUERY_CONFIG).and_then(|service| read_start_mode(&service)) {
        Ok(mode) => mode,
        Err(ServiceControlError::NotFound) => ServiceStartMode::NotInstalled,
        Err(_) => ServiceStartMode::Unknown,
    }
}

/// Reads or updates the SCM autostart mode. `None` reads without elevation; `Some` requires admin rights.
pub fn service_autostart(enable: Option<bool>) -> Result<ServiceStartMode, ServiceControlError> {
    let Some(enable) = enable else {
        return read_start_mode(&open_service(ServiceAccess::QUERY_CONFIG)?);
    };
    if !is_elevated()? {
        return Err(ServiceControlError::AdminRequired);
    }
    let service = open_service(ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG)?;
    let current = read_start_mode(&service)?;
    configure_autostart(
        current,
        enable,
        || service.set_delayed_auto_start(true).map_err(map_scm_error),
        |start_type| set_start_type(&service, start_type),
    )?;
    let actual = read_start_mode(&service)?;
    let expected = if enable {
        ServiceStartMode::DelayedAuto
    } else {
        ServiceStartMode::Demand
    };
    if actual != expected {
        return Err(ServiceControlError::Scm(format!(
            "expected startup mode {}, observed {}",
            expected.label(),
            actual.label(),
        )));
    }
    Ok(actual)
}

fn configure_autostart(
    current: ServiceStartMode,
    enable: bool,
    mark_delayed: impl FnOnce() -> Result<(), ServiceControlError>,
    set_type: impl FnOnce(ServiceStartType) -> Result<(), ServiceControlError>,
) -> Result<(), ServiceControlError> {
    use ServiceStartMode::{Auto, DelayedAuto, Demand};

    match (current, enable) {
        (Demand, false) | (DelayedAuto, true) => Ok(()),
        (Demand | Auto, true) => {
            // SCM allows setting the flag while demand-started. If either call
            // fails, a demand-start service still does not start at boot.
            mark_delayed()?;
            if current == Demand {
                set_type(ServiceStartType::AutoStart)?;
            }
            Ok(())
        }
        (DelayedAuto | Auto, false) => {
            // The delayed flag has no effect in demand mode. Keep it set so
            // an overlapping enable cannot accidentally configure plain auto.
            set_type(ServiceStartType::OnDemand)
        }
        _ => Err(ServiceControlError::Scm(format!(
            "unsupported current service start mode: {current:?}"
        ))),
    }
}

fn read_start_mode(service: &Service) -> Result<ServiceStartMode, ServiceControlError> {
    use ServiceStartMode::{Auto, DelayedAuto, Demand, Disabled, Other};

    match service.query_config().map_err(map_scm_error)?.start_type {
        ServiceStartType::OnDemand => Ok(Demand),
        ServiceStartType::Disabled => Ok(Disabled),
        ServiceStartType::AutoStart => {
            let mut info = SERVICE_DELAYED_AUTO_START_INFO::default();
            let mut needed = 0;
            // SAFETY: the live service handle has QUERY_CONFIG and info is an
            // aligned writable structure of the specified size.
            let queried = unsafe {
                QueryServiceConfig2W(
                    service.raw_handle(),
                    SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                    (&mut info as *mut SERVICE_DELAYED_AUTO_START_INFO).cast(),
                    std::mem::size_of_val(&info) as u32,
                    &mut needed,
                )
            };
            if queried == 0 {
                return Err(win32_error("QueryServiceConfig2W"));
            }
            Ok(if info.fDelayedAutostart != 0 {
                DelayedAuto
            } else {
                Auto
            })
        }
        _ => Ok(Other),
    }
}

fn set_start_type(
    service: &Service,
    start_type: ServiceStartType,
) -> Result<(), ServiceControlError> {
    // SAFETY: the live service handle has CHANGE_CONFIG. Null parameters and
    // SERVICE_NO_CHANGE preserve every field except the requested start type.
    let changed = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            start_type.to_raw(),
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if changed == 0 {
        return Err(win32_error("ChangeServiceConfigW"));
    }
    Ok(())
}

/// Configured image path of the AdaptiveDPI service, read from the SCM.
///
/// This is the authoritative path of the server binary: environment variables
/// and the pipe name itself prove nothing about which process serves the pipe.
///
/// # Errors
///
/// [ServiceControlError::NotFound] when the service is not installed, or the
/// usual SCM error for a rejected query.
pub fn service_image_path() -> Result<PathBuf, ServiceControlError> {
    open_service(ServiceAccess::QUERY_CONFIG)?
        .query_config()
        .map(|config| executable_path_without_quotes(&config.executable_path))
        .map_err(map_scm_error)
}

/// Strips SCM quoting from a binary path.
///
/// `windows-service` returns `lpBinaryPathName` verbatim, and the SCM stores
/// it quoted when the path contains spaces (`"C:\\Program Files\\..."`,
/// optionally followed by launch arguments). Comparing that verbatim string
/// against the pipe server image from `QueryFullProcessImageNameW` can never
/// match, which broke every elevated CLI call (status/apply) while
/// non-elevated calls masked it behind the access-denied early return.
fn executable_path_without_quotes(raw: &Path) -> PathBuf {
    let text = raw.to_string_lossy();
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => PathBuf::from(&rest[..end]),
            None => PathBuf::from(rest),
        };
    }
    PathBuf::from(trimmed)
}
/// Отсутствие службы — наблюдаемое `NotFound`; прочие ошибки WinAPI остаются
/// `Scm`, причём числовой код и текст источника сохраняются в сообщении:
/// `windows-service` печатает для `Winapi` только общее «IO error in winapi
/// call».
pub(crate) fn map_scm_error(error: ScmError) -> ServiceControlError {
    match error {
        ScmError::Winapi(source) => match source.raw_os_error() {
            Some(code) if code == ERROR_SERVICE_DOES_NOT_EXIST as i32 => {
                ServiceControlError::NotFound
            }
            Some(code) if code == ERROR_SERVICE_MARKED_FOR_DELETE as i32 => {
                ServiceControlError::MarkedForDeletion
            }
            Some(code) => ServiceControlError::Scm(format!("win32 error {code}: {source}")),
            None => ServiceControlError::Scm(format!("winapi error: {source}")),
        },
        other => ServiceControlError::Scm(other.to_string()),
    }
}

/// Проверяет членство текущего токена в группе Administrators.
///
/// `CheckTokenMembership` с null handle использует действующий токен потока /
/// процесса, поэтому отдельный `OpenProcessToken` не нужен.
fn is_elevated() -> Result<bool, ServiceControlError> {
    // 68 байт выровнены под u32: SID пишется в этот буфер без выделения памяти.
    let mut administrators = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: буфер имеет размер SECURITY_MAX_SID_SIZE и выровнен под u32, а
    // size сообщает API его точную длину. Домен не нужен для builtin SID.
    let created = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            administrators.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if created == 0 {
        return Err(win32_error("CreateWellKnownSid"));
    }

    let mut member = 0;
    // SAFETY: SID инициализирован вызовом выше и живёт до конца функции;
    // member — локальная переменная, которую API только записывает.
    let checked = unsafe {
        CheckTokenMembership(null_mut(), administrators.as_mut_ptr().cast(), &mut member)
    };
    if checked == 0 {
        return Err(win32_error("CheckTokenMembership"));
    }
    Ok(member != 0)
}

/// Clears the standard-output console buffer and homes the cursor.
///
/// Best effort: a redirected or missing console is a no-op. VT escape
/// sequences are not printed because classic conhost does not interpret
/// them unless virtual-terminal processing is enabled.
pub fn clear_console() {
    // SAFETY: GetStdHandle takes no arguments and returns a borrowed handle.
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return;
    }
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: the handle comes from GetStdHandle and info is a writable,
    // correctly sized structure.
    if unsafe { GetConsoleScreenBufferInfo(handle, &mut info) } == 0 {
        return;
    }
    let (width, height) = (info.dwSize.X, info.dwSize.Y);
    if width <= 0 || height <= 0 {
        return;
    }
    let cells = u32::from(width as u16) * u32::from(height as u16);
    let origin = COORD { X: 0, Y: 0 };
    let mut written = 0u32;
    // SAFETY: the handle is an open console handle and origin lies inside
    // the buffer measured above; written is writable. Individual failures
    // leave a partially cleared screen, which is acceptable for a menu
    // redraw.
    unsafe {
        FillConsoleOutputCharacterW(handle, u16::from(b' '), cells, origin, &mut written);
        FillConsoleOutputAttribute(handle, info.wAttributes, cells, origin, &mut written);
        SetConsoleCursorPosition(handle, origin);
    }
}

/// Relaunches the executable elevated and returns the exit code of the child.
///
/// The arguments are quoted with `quote_command_line` and passed as the
/// parameter string, so the child parses them back exactly as given. The UAC
/// prompt is raised through ShellExecuteExW with the `runas` verb and
/// SW_SHOWNORMAL: an elevated child always gets its own console, so no
/// console-inheritance flags are set. The call waits for the child to exit.
///
/// # Errors
///
/// Returns [`ServiceControlError::AdminRequired`] when the user dismisses the
/// UAC prompt, and [`ServiceControlError::Scm`] when the child cannot be
/// started, waited for or queried.
pub fn relaunch_elevated(executable: &Path, args: &[String]) -> Result<u32, ServiceControlError> {
    let file: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let parameters: Vec<u16> = quote_command_line(args)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: info is fully initialized; every string pointer refers to a
    // NUL-terminated buffer that lives until the call returns, and cbSize
    // matches the struct. The returned process handle is owned by the guard.
    let launched = unsafe { ShellExecuteExW(&mut info) };
    if launched == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(ServiceControlError::AdminRequired);
        }
        return Err(ServiceControlError::Scm(format!(
            "ShellExecuteExW failed: {error}"
        )));
    }
    let process = ProcessHandle(info.hProcess);
    // SAFETY: the handle comes from ShellExecuteExW with
    // SEE_MASK_NOCLOSEPROCESS and stays open in the guard until after the wait.
    let waited = unsafe { WaitForSingleObject(process.0, INFINITE) };
    if waited != WAIT_OBJECT_0 {
        return Err(win32_error("WaitForSingleObject"));
    }
    let mut exit_code = 0u32;
    // SAFETY: the process handle is still open and exit_code is writable.
    let queried = unsafe { GetExitCodeProcess(process.0, &mut exit_code) };
    if queried == 0 {
        return Err(win32_error("GetExitCodeProcess"));
    }
    Ok(exit_code)
}

/// Relaunches the executable elevated without waiting for it.
///
/// ShellExecuteExW with the `runas` verb and SW_SHOWNORMAL, but without
/// SEE_MASK_NOCLOSEPROCESS: no process handle is requested, nothing is
/// waited for and the caller returns immediately. The non-elevated parent
/// can exit and close its console while only the elevated child window
/// stays visible. The arguments are quoted with `quote_command_line`.
///
/// # Errors
///
/// Returns [`ServiceControlError::AdminRequired`] when the user dismisses
/// the UAC prompt, and [`ServiceControlError::Scm`] when the child cannot
/// be started.
pub fn relaunch_elevated_detached(
    executable: &Path,
    args: &[String],
) -> Result<(), ServiceControlError> {
    let file: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let parameters: Vec<u16> = quote_command_line(args)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: info is fully initialized; every string pointer refers to a
    // NUL-terminated buffer that lives until the call returns, and cbSize
    // matches the struct. No process handle is requested, so none leaks.
    let launched = unsafe { ShellExecuteExW(&mut info) };
    if launched == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(ServiceControlError::AdminRequired);
        }
        return Err(ServiceControlError::Scm(format!(
            "ShellExecuteExW failed: {error}"
        )));
    }
    Ok(())
}

/// Quotes arguments so CommandLineToArgvW parses them back unchanged.
///
/// An argument is quoted when it is empty, contains a space, tab or quote, or
/// ends with a backslash: unquoted, a trailing backslash would escape the
/// closing quote. Backslashes before a quote or the closing quote are doubled,
/// and embedded quotes are escaped.
fn quote_command_line(args: &[String]) -> String {
    let mut command_line = String::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            command_line.push(' ');
        }
        let needs_quotes = arg.is_empty()
            || arg
                .chars()
                .any(|character| matches!(character, ' ' | '\t' | '"'))
            || arg.ends_with('\\');
        if !needs_quotes {
            command_line.push_str(arg);
            continue;
        }
        command_line.push('"');
        let mut backslashes = 0;
        for character in arg.chars() {
            match character {
                '\\' => backslashes += 1,
                '"' => {
                    // 2n backslashes plus the escaped quote itself.
                    command_line.push_str(&"\\".repeat(backslashes * 2 + 1));
                    command_line.push('"');
                    backslashes = 0;
                }
                other => {
                    command_line.push_str(&"\\".repeat(backslashes));
                    command_line.push(other);
                    backslashes = 0;
                }
            }
        }
        // Double the trailing backslashes so they stay literal before the
        // closing quote.
        command_line.push_str(&"\\".repeat(backslashes * 2));
        command_line.push('"');
    }
    command_line
}

/// Owns the process handle returned by ShellExecuteExW with
/// SEE_MASK_NOCLOSEPROCESS; it is closed exactly once, on every path.
struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the handle and closes it once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Ошибка WinAPI с именем операции; код сохраняется в тексте для диагностики.
fn win32_error(operation: &str) -> ServiceControlError {
    ServiceControlError::Scm(format!(
        "{operation} failed: {}",
        io::Error::last_os_error()
    ))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use windows_service::service::{
        ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
    };
    use windows_service::Error as ScmError;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
        ERROR_SERVICE_MARKED_FOR_DELETE,
    };

    use super::{
        executable_path_without_quotes, finish_registration, map_scm_error, quote_command_line,
    };
    use crate::service_manager::ServiceControlError;

    fn empty_recovery() -> ServiceFailureActions {
        ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::ZERO),
            reboot_msg: None,
            command: None,
            actions: None,
        }
    }

    #[test]
    fn recovery_registration_writes_the_crash_plan_once_and_keeps_the_service() {
        let mut writes = Vec::new();
        finish_registration(
            Ok((empty_recovery(), false)),
            |policy| {
                writes.push(policy);
                Ok(())
            },
            || panic!("successful registration must keep the service"),
        )
        .unwrap();
        assert_eq!(writes.len(), 1);
        let policy = &writes[0];
        assert_eq!(
            policy.reset_period,
            ServiceFailureResetPeriod::After(Duration::from_secs(86_400))
        );
        let actions = policy.actions.as_ref().unwrap();
        assert_eq!(
            actions
                .iter()
                .map(|action| (action.action_type, action.delay))
                .collect::<Vec<_>>(),
            [
                (ServiceActionType::Restart, Duration::from_secs(10)),
                (ServiceActionType::Restart, Duration::from_secs(60)),
                (ServiceActionType::None, Duration::ZERO),
            ]
        );
    }

    #[test]
    fn recovery_registration_preserves_external_policy_and_rolls_back_errors() {
        finish_registration(
            Ok((empty_recovery(), true)),
            |_| panic!("external configuration must be preserved"),
            || panic!("existing policy is a success"),
        )
        .unwrap();

        let mut deleted = false;
        let result = finish_registration(
            Err(ServiceControlError::Scm("query failed".into())),
            |_| panic!("must read the configuration before writing"),
            || {
                deleted = true;
                Ok(())
            },
        );
        assert!(deleted);
        assert!(
            matches!(result, Err(ServiceControlError::Scm(message)) if message == "query failed")
        );

        let error = finish_registration(
            Ok((empty_recovery(), false)),
            |_| Err(ServiceControlError::Scm("write failed".into())),
            || Err(ServiceControlError::Scm("delete failed".into())),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("write failed") && error.contains("delete failed"));
    }

    #[test]
    fn enable_marks_delay_before_switching_to_auto() {
        use super::{configure_autostart, ServiceStartMode, ServiceStartType};
        use std::cell::Cell;

        let marked = Cell::new(false);
        configure_autostart(
            ServiceStartMode::Demand,
            true,
            || {
                marked.set(true);
                Ok(())
            },
            |start_type| {
                assert!(marked.get());
                assert_eq!(start_type, ServiceStartType::AutoStart);
                Ok(())
            },
        )
        .unwrap();
        assert!(marked.get());
    }

    #[test]
    fn enable_keeps_demand_if_marking_delay_fails() {
        use super::{configure_autostart, ServiceStartMode};

        let error = ServiceControlError::Scm("delay update failed".to_owned());
        assert_eq!(
            configure_autostart(
                ServiceStartMode::Demand,
                true,
                || Err(error.clone()),
                |_| panic!("failed delay update must prevent automatic start"),
            ),
            Err(error),
        );
    }

    #[test]
    fn enable_propagates_start_type_failure_after_marking_delay() {
        use super::{configure_autostart, ServiceStartMode, ServiceStartType};
        use std::cell::Cell;

        let marked = Cell::new(false);
        let error = ServiceControlError::Scm("start type update failed".to_owned());
        assert_eq!(
            configure_autostart(
                ServiceStartMode::Demand,
                true,
                || {
                    marked.set(true);
                    Ok(())
                },
                |start_type| {
                    assert!(marked.get());
                    assert_eq!(start_type, ServiceStartType::AutoStart);
                    Err(error.clone())
                },
            ),
            Err(error),
        );
    }

    #[test]
    fn disable_switches_to_demand_without_clearing_delay() {
        use super::{configure_autostart, ServiceStartMode, ServiceStartType};

        configure_autostart(
            ServiceStartMode::DelayedAuto,
            false,
            || panic!("disable must leave the delay flag alone"),
            |start_type| {
                assert_eq!(start_type, ServiceStartType::OnDemand);
                Ok(())
            },
        )
        .unwrap();
    }

    fn winapi_error(code: u32) -> ScmError {
        ScmError::Winapi(io::Error::from_raw_os_error(code as i32))
    }

    #[test]
    fn a_marked_for_deletion_service_maps_to_its_own_variant() {
        assert_eq!(
            map_scm_error(winapi_error(ERROR_SERVICE_MARKED_FOR_DELETE)),
            ServiceControlError::MarkedForDeletion
        );
    }

    #[test]
    fn missing_service_error_becomes_not_found() {
        assert_eq!(
            map_scm_error(winapi_error(ERROR_SERVICE_DOES_NOT_EXIST)),
            ServiceControlError::NotFound
        );
    }

    #[test]
    fn other_winapi_errors_stay_scm_and_keep_the_numeric_code() {
        for code in [ERROR_ACCESS_DENIED, ERROR_SERVICE_EXISTS] {
            let source = io::Error::from_raw_os_error(code as i32).to_string();
            match map_scm_error(winapi_error(code)) {
                ServiceControlError::Scm(message) => {
                    assert!(
                        message.starts_with(&format!("win32 error {code}")),
                        "code {code} is missing from {message}"
                    );
                    assert!(
                        message.contains(&source),
                        "source text is missing from {message}"
                    );
                }
                other => panic!("win32 error {code} must stay Scm, got {other:?}"),
            }
        }
    }

    #[test]
    fn winapi_errors_without_a_numeric_code_keep_the_source_text() {
        let error = ScmError::Winapi(io::Error::other("descriptor unavailable"));
        match map_scm_error(error) {
            ServiceControlError::Scm(message) => assert!(
                message.contains("descriptor unavailable"),
                "source text is missing from {message}"
            ),
            other => panic!("expected Scm, got {other:?}"),
        }
    }

    #[test]
    fn quoted_scm_image_path_loses_its_quotes_and_arguments() {
        // The SCM stores the binary path quoted when it contains spaces;
        // windows-service returns it verbatim. An elevated client could
        // therefore never match the pipe server image against it.
        assert_eq!(
            executable_path_without_quotes(std::path::Path::new(
                "\"C:\\Program Files\\AdaptiveDPI\\adpi-service.exe\""
            )),
            std::path::PathBuf::from("C:\\Program Files\\AdaptiveDPI\\adpi-service.exe")
        );
        assert_eq!(
            executable_path_without_quotes(std::path::Path::new(
                "\"C:\\Program Files\\AdaptiveDPI\\adpi-service.exe\" --flag"
            )),
            std::path::PathBuf::from("C:\\Program Files\\AdaptiveDPI\\adpi-service.exe")
        );
        assert_eq!(
            executable_path_without_quotes(std::path::Path::new("C:\\svc\\adpi-service.exe")),
            std::path::PathBuf::from("C:\\svc\\adpi-service.exe")
        );
    }

    #[test]
    fn quote_plain_and_spaced_args() {
        assert_eq!(quote_command_line(&["plain".to_string()]), "plain");
        assert_eq!(
            quote_command_line(&["C:\\Program Files\\a b.exe".to_string()]),
            "\"C:\\Program Files\\a b.exe\""
        );
    }

    #[test]
    fn quote_empty_trailing_backslash_and_embedded_quote() {
        assert_eq!(quote_command_line(&[String::new()]), "\"\"");
        assert_eq!(
            quote_command_line(&["C:\\dir\\".to_string()]),
            "\"C:\\dir\\\\\""
        );
        assert_eq!(quote_command_line(&["a\"b".to_string()]), "\"a\\\"b\"");
    }

    #[test]
    fn non_winapi_errors_stay_scm() {
        match map_scm_error(ScmError::LaunchArgumentsNotSupported) {
            ServiceControlError::Scm(message) => assert!(
                message.contains("kernel drivers do not support launch arguments"),
                "unexpected message: {message}"
            ),
            other => panic!("expected Scm, got {other:?}"),
        }
    }
}
