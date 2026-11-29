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
use std::path::Path;
use std::ptr::null_mut;

use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::ServiceManager;
use windows_service::Error as ScmError;
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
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

/// Права менеджера SCM для чтения состояния и управления службой.
pub const MANAGER_ACCESS: ServiceManagerAccess = ServiceManagerAccess::CONNECT;

/// Права менеджера SCM для регистрации службы.
///
/// `SC_MANAGER_CREATE_SERVICE` запрашивается только здесь, чтобы остальные
/// операции оставались доступны без прав администратора.
pub const CREATE_MANAGER_ACCESS: ServiceManagerAccess =
    ServiceManagerAccess::CONNECT.union(ServiceManagerAccess::CREATE_SERVICE);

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
        let _manager = manager(MANAGER_ACCESS)?;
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
        let manager = manager(CREATE_MANAGER_ACCESS)?;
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
    manager(MANAGER_ACCESS)?
        .open_service(SERVICE_NAME, access)
        .map_err(map_scm_error)
}

/// Отсутствие службы — наблюдаемое `NotFound`; прочие ошибки WinAPI остаются
/// `Scm`, чтобы вызывающий видел исходный код.
fn map_scm_error(error: ScmError) -> ServiceControlError {
    match error {
        ScmError::Winapi(source)
            if source.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            ServiceControlError::NotFound
        }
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
