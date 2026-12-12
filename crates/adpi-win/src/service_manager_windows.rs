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
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;
use windows_service::Error as ScmError;
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE,
};

use crate::service::SERVICE_NAME;
use crate::service_manager::{Scm, ServiceControlError, ServiceState};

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
    .union(ServiceAccess::START)
    .union(ServiceAccess::STOP)
    .union(ServiceAccess::DELETE);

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
        manager
            .create_service(&service_info(executable_path), SERVICE_ACCESS)
            .map_err(map_scm_error)?;
        Ok(())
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

    use windows_service::Error as ScmError;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
        ERROR_SERVICE_MARKED_FOR_DELETE,
    };

    use super::{executable_path_without_quotes, map_scm_error};
    use crate::service_manager::ServiceControlError;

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
