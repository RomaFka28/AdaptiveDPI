//! Named pipe сервер и клиент для локального IPC AdaptiveDPI.
//!
//! Канал создаётся только как `\\.\pipe\AdaptiveDPI.<SID>`. DACL разрешает ровно
//! SID владельца и группу Administrators, наследование ACE запрещено, удалённые
//! клиенты отклоняются флагом PIPE_REJECT_REMOTE_CLIENTS, а после первого кадра
//! сервер дополнительно проверяет impersonation token клиента и передаёт
//! `ClientIdentity` в dispatch.
//!
//! Владелец в DACL и объектный владелец pipe — разные поля security descriptor.
//! DACL всегда разрешает ровно пользовательский SID и Administrators, но сам
//! объект наследует owner токена создателя: под LocalSystem это SYSTEM, под
//! LocalService/NetworkService — соответствующий сервисный аккаунт, а процесс
//! администратора создаёт объект с owner Administrators. Клиент принимает
//! только ожидаемый пользовательский SID и доверенный набор сервисных
//! владельцев (`TRUSTED_PIPE_OBJECT_OWNER_SIDS`), и никогда не ослабляет
//! точную проверку ACE.
//!
//! Все операции ввода-вывода overlapped: у сервера есть idle/write таймауты, у
//! клиента — read/write таймауты, а stop отменяет ожидающие операции и
//! дожидается завершения всех connection-потоков. Сетевых сокетов и драйверных
//! вызовов здесь нет.

use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use adpi_ipc::{
    canonicalize_sid, decode_frame, encode_frame, AclError, FrameDecoder, LocalEndpoint, PipeAcl,
    ProtocolError, RecvFrame, MAX_FRAME_SIZE, PIPE_NAME_PREFIX,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE,
    ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, GetSecurityDescriptorControl, GetTokenInformation, LookupAccountSidW,
    RevertToSelf, SidTypeUser, TokenUser, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR_CONTROL, SE_DACL_PROTECTED, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IMPERSONATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
    GetNamedPipeServerSessionId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken,
    OpenThreadToken, QueryFullProcessImageNameW, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

pub use adpi_ipc::PIPE_NAME_PREFIX as PIPE_PREFIX;

/// Число одновременных экземпляров pipe по умолчанию.
pub const DEFAULT_MAX_INSTANCES: u32 = 8;
/// Жёсткий верхний предел одновременно обслуживаемых соединений.
const MAX_CONCURRENT_CONNECTIONS: usize = 32;

const CONNECT_RETRY: Duration = Duration::from_millis(5);
const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_BUFFER_SIZE: u32 = (MAX_FRAME_SIZE as u32) + 4;
const SERVER_POLL_INTERVAL: Duration = Duration::from_millis(10);
const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Бюджет записи одного ответа сервиса.
///
/// CLI обязан выбирать бюджет ожидания строго больше этого
/// значения, иначе медленный ответ считался бы таймаутом до того,
/// как сервис сам сдался.
pub const SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Худшее время, за которое сервис обязан ответить на команду.
///
/// Команда может ждать control-loop до
/// [`crate::service::CONTROL_TIMEOUT`], а затем ответ ещё пишется в канал за
/// [`SERVER_WRITE_TIMEOUT`]. CLI обязан выбирать бюджет строго больше этой
/// суммы, иначе штатный ответ считался бы таймаутом.
pub const MAX_SERVER_RESPONSE_TIME: Duration =
    crate::service::CONTROL_TIMEOUT.saturating_add(SERVER_WRITE_TIMEOUT);

/// Таймауты и granularity опроса overlapped-операций.
#[derive(Clone, Copy, Debug)]
pub struct PipeLimits {
    /// Максимальное время ожидания данных от уже подключённого клиента.
    pub client_idle_timeout: Duration,
    /// Максимальное время записи одного ответа.
    pub write_timeout: Duration,
    /// Интервал опроса завершения и флага остановки.
    pub poll_interval: Duration,
}

impl PipeLimits {
    /// Значения по умолчанию: 30 s idle, 5 s write, 10 ms polling.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            client_idle_timeout: SERVER_IDLE_TIMEOUT,
            write_timeout: SERVER_WRITE_TIMEOUT,
            poll_interval: SERVER_POLL_INTERVAL,
        }
    }
}

impl Default for PipeLimits {
    fn default() -> Self {
        Self::new()
    }
}

/// Идентичность клиента, проверенная impersonation token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientIdentity {
    /// SID пользователя клиента.
    pub sid: String,
    /// Совпадает ли SID с владельцем канала.
    pub is_owner: bool,
    /// Является ли клиент членом Administrators.
    pub is_admin: bool,
}

impl ClientIdentity {
    /// Мутирующие команды разрешены только администраторам.
    #[must_use]
    pub const fn may_mutate(&self) -> bool {
        self.is_admin
    }
}

/// Ошибка named pipe сервера или клиента.
#[derive(Debug)]
pub enum IpcServerError {
    /// Некорректная ACL policy.
    Acl(AclError),
    /// Имя не является локальным именем named pipe.
    InvalidPipeName(String),
    /// Некорректная конфигурация сервера.
    InvalidConfiguration(&'static str),
    /// Ошибка Win32 API.
    Win32 {
        /// Вызванная операция.
        operation: &'static str,
        /// Код Win32.
        code: u32,
    },
    /// Операция не завершилась за отведённое время.
    Timeout {
        /// Вызванная операция.
        operation: &'static str,
    },
    /// Операция отменена остановкой сервера.
    Cancelled,
    /// Ошибка протокола.
    Protocol(ProtocolError),
    /// Клиент не прошёл проверку владельца.
    ClientRejected(String),
    /// Pipe ещё не создан или уже закрыт.
    NotBound,
    /// Имя канала уже занято другим процессом или пользователем.
    NameInUse {
        /// Каноническое имя канала.
        name: String,
        /// Код Win32, с которым не удалось создать первый экземпляр.
        code: u32,
    },
    /// Владелец или DACL подключённого канала не совпал с ожидаемым.
    DaclMismatch(String),
    /// Процесс-сервер канала не тот, которому клиент доверяет.
    ServerProcess(String),
    /// Явный SID владельца не является пользовательским аккаунтом.
    NotUserSid(String),
}

fn is_eof_code(code: u32) -> bool {
    matches!(
        code,
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
    )
}

impl IpcServerError {
    /// Returns true when a client connected and disconnected before the server
    /// finished ConnectNamedPipe; that is a normal race, not a server failure.
    fn is_client_gone(&self) -> bool {
        matches!(
            self,
            Self::Win32 { code, .. }
                if *code == ERROR_NO_DATA
                    || *code == ERROR_BROKEN_PIPE
                    || *code == ERROR_PIPE_NOT_CONNECTED
        )
    }

    /// Returns true when the client could not find a live pipe instance.
    ///
    /// The CLI reports that as a closed/unreachable transport, not as a Win32
    /// class error: no service is a normal state, not an API failure.
    #[must_use]
    pub fn is_missing_pipe(&self) -> bool {
        match self {
            Self::Win32 { code, .. } => {
                *code == ERROR_FILE_NOT_FOUND || *code == ERROR_PIPE_NOT_CONNECTED
            }
            _ => false,
        }
    }

    fn win32(operation: &'static str) -> Self {
        // SAFETY: GetLastError не принимает аргументов.
        Self::Win32 {
            operation,
            code: unsafe { GetLastError() },
        }
    }
}

impl fmt::Display for IpcServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acl(error) => write!(f, "invalid pipe ACL: {error}"),
            Self::InvalidPipeName(name) => write!(f, "invalid local pipe name: {name}"),
            Self::InvalidConfiguration(message) => {
                write!(f, "invalid pipe configuration: {message}")
            }
            Self::Win32 { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
            Self::Timeout { operation } => write!(f, "{operation} timed out"),
            Self::Cancelled => f.write_str("pipe operation was cancelled"),
            Self::Protocol(error) => write!(f, "pipe protocol error: {error}"),
            Self::ClientRejected(sid) => write!(f, "pipe client {sid} is not allowed"),
            Self::NotBound => f.write_str("pipe server is not bound"),
            Self::NameInUse { name, code } => write!(
                f,
                "pipe name {name} is already occupied (Win32 error {code}); another process or user owns it"
            ),
            Self::DaclMismatch(message) => write!(f, "pipe security mismatch: {message}"),
            Self::ServerProcess(message) => write!(f, "pipe server process mismatch: {message}"),
            Self::NotUserSid(sid) => {
                write!(f, "owner SID {sid} is not a user account; group SIDs cannot own the user pipe")
            }
        }
    }
}

impl std::error::Error for IpcServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Acl(error) => Some(error),
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}

impl From<AclError> for IpcServerError {
    fn from(error: AclError) -> Self {
        Self::Acl(error)
    }
}

impl From<ProtocolError> for IpcServerError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// Системные SID, которым разрешено владеть объектом pipe при защищённом DACL.
///
/// Допускаются только LocalSystem (`S-1-5-18`) и Administrators (`S-1-5-32-544`).
pub const TRUSTED_PIPE_OBJECT_OWNER_SIDS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Возвращает true, если SID может быть объектным владельцем pipe.
///
/// Функция не даёт прав: она отвечает только за поле Owner. Доступ к каналу
/// определяет DACL, который проверяется точно и отдельно.
#[must_use]
pub fn is_trusted_pipe_object_owner(sid: &str) -> bool {
    canonicalize_sid(sid)
        .is_some_and(|canonical| TRUSTED_PIPE_OBJECT_OWNER_SIDS.contains(&canonical.as_str()))
}

/// DACL и объектный владелец, прочитанные с реального pipe handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeDacl {
    /// SID объектного владельца pipe (не SID из DACL).
    pub owner_sid: String,
    /// SID разрешённых ACE в порядке DACL.
    ///
    /// Содержит только записи типа `ACCESS_ALLOWED_ACE_TYPE`; deny, audit и
    /// object ACE сюда не попадают.
    pub sids: Vec<String>,
    /// Полное число ACE в DACL.
    ///
    /// Должно совпадать с длиной [`PipeDacl::sids`]; иначе в DACL есть записи,
    /// которые проверка не интерпретирует, и такой DACL отклоняется.
    pub ace_count: u32,
    /// Защищён ли DACL от наследования.
    pub protected: bool,
}

/// Возвращает каноническое имя канала для SID владельца.
pub fn pipe_name(owner_sid: &str) -> Result<String, IpcServerError> {
    Ok(adpi_ipc::pipe_name(owner_sid)?)
}

/// Строит protected DACL только для владельца и Administrators.
///
/// Обе записи — `ACCESS_ALLOWED_ACE_TYPE` с маской `GA`; другого типа ACE
/// политика не создаёт. [`verify_pipe_dacl`] сравнивает тип ACE и набор SID,
/// но не маски доступа.
#[must_use]
pub fn security_descriptor_sddl(acl: &PipeAcl) -> String {
    format!(
        "D:P(A;;GA;;;{})(A;;GA;;;{})",
        acl.owner_sid(),
        acl.administrators_sid()
    )
}

/// Возвращает SID пользователя текущего процесса.
///
/// Это fallback для интерактивного запуска. Служба должна получить SID
/// владельца явно (см. `adpi_service::owner`), иначе под LocalSystem канал
/// будет принадлежать SYSTEM.
pub fn current_user_sid() -> Result<String, IpcServerError> {
    // SAFETY: все handles и буферы принадлежат этому вызову; размер буфера
    // проверяется перед вторым GetTokenInformation.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(IpcServerError::win32("OpenProcessToken"));
        }
        let _token = HandleGuard(token);

        let mut length = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
        if length == 0 {
            return Err(IpcServerError::win32("GetTokenInformation"));
        }
        let mut buffer = vec![0u64; (length as usize).div_ceil(size_of::<u64>())];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        ) == 0
        {
            return Err(IpcServerError::win32("GetTokenInformation"));
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        sid_to_string(user.User.Sid)
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: guard owns the handle and closes it exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedSid(PSID);

impl OwnedSid {
    fn from_string(sid: &str) -> Result<Self, IpcServerError> {
        let sid = wide(sid);
        let mut raw: PSID = null_mut();
        // SAFETY: строка NUL-terminated, указатель на результат освобождается
        // через LocalFree в Drop.
        let converted = unsafe { ConvertStringSidToSidW(sid.as_ptr(), &mut raw) };
        if converted == 0 {
            return Err(IpcServerError::win32("ConvertStringSidToSidW"));
        }
        Ok(Self(raw))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SID выделен ConvertStringSidToSidW и ещё не освобождён.
            unsafe {
                LocalFree(self.0.cast::<c_void>() as HLOCAL);
            }
        }
    }
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, IpcServerError> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut size = 0u32;
        // SAFETY: вход NUL-terminated, выход выделяется LocalAlloc и
        // освобождается в Drop.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION,
                &mut descriptor,
                &mut size,
            )
        };
        if converted == 0 {
            return Err(IpcServerError::win32(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self(descriptor))
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: descriptor выделен advapi32 и ещё не освобождён.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct PipeHandle(HANDLE);

impl PipeHandle {
    const fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: handle принадлежит этому объекту и закрывается один раз.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

// SAFETY: HANDLE is a raw pointer, but the pipe handle has a single owner and
// is only moved to the connection thread that serves it.
unsafe impl Send for PipeHandle {}

#[derive(Debug)]
struct EventHandle(HANDLE);

impl EventHandle {
    fn new_manual_reset() -> Result<Self, IpcServerError> {
        // SAFETY: creating an unnamed manual-reset non-signaled event.
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            return Err(IpcServerError::win32("CreateEventW"));
        }
        Ok(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn signal(&self) {
        // SAFETY: handle is a valid Win32 event handle owned by EventHandle.
        unsafe {
            SetEvent(self.0);
        }
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle is owned by EventHandle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

// SAFETY: Win32 event handles can be waited/signaled across threads.
unsafe impl Send for EventHandle {}
unsafe impl Sync for EventHandle {}

/// Разделяемый флаг и событие остановки сервера.
#[derive(Clone, Debug)]
pub struct PipeStopHandle {
    stop: Arc<AtomicBool>,
    stop_event: Arc<EventHandle>,
}

impl PipeStopHandle {
    /// Запрашивает остановку и немедленно пробуждает ожидающие overlapped-операции.
    pub fn request(&self) {
        self.stop.store(true, Ordering::Release);
        self.stop_event.signal();
    }
}

/// Счётчики соединений, по которым видно, что handles не накапливаются.
#[derive(Debug, Default)]
pub struct PipeStats {
    active: AtomicUsize,
    peak: AtomicUsize,
    total: AtomicU64,
    reaped: AtomicU64,
}

impl PipeStats {
    /// Сколько соединений обслуживается прямо сейчас.
    #[must_use]
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Максимум одновременно обслуживаемых соединений.
    #[must_use]
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }

    /// Сколько соединений принято за время работы сервера.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Сколько завершённых JoinHandle уже reap-нуто.
    #[must_use]
    pub fn reaped(&self) -> u64 {
        self.reaped.load(Ordering::Relaxed)
    }
}

struct ActiveConnection {
    stats: Arc<PipeStats>,
}

impl ActiveConnection {
    fn new(stats: Arc<PipeStats>) -> Self {
        let active = stats.active.fetch_add(1, Ordering::AcqRel) + 1;
        stats.peak.fetch_max(active, Ordering::AcqRel);
        Self { stats }
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.stats.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Named pipe сервер с ACL владельца и Administrators.
pub struct PipeServer {
    name: String,
    acl: PipeAcl,
    max_instances: u32,
    limits: PipeLimits,
    stop: Arc<AtomicBool>,
    stop_event: Arc<EventHandle>,
    stats: Arc<PipeStats>,
    first: Option<PipeHandle>,
}

impl PipeServer {
    /// Создаёт первый экземпляр канонического канала из `LocalEndpoint`.
    ///
    /// Имя и ACL берутся из одного endpoint, поэтому сервис и CLI не могут
    /// вычислить разные имена для одного владельца.
    pub fn bind_endpoint(
        endpoint: &LocalEndpoint,
        max_instances: u32,
    ) -> Result<Self, IpcServerError> {
        Self::bind_with_name_limits(
            endpoint.pipe_name(),
            endpoint.acl(),
            max_instances,
            PipeLimits::default(),
        )
    }

    /// Создаёт первый экземпляр канонического канала для ACL владельца.
    pub fn bind(acl: PipeAcl, max_instances: u32) -> Result<Self, IpcServerError> {
        let endpoint = LocalEndpoint::new(acl.owner_sid())?;
        Self::bind_with_name_limits(
            endpoint.pipe_name(),
            acl,
            max_instances,
            PipeLimits::default(),
        )
    }

    /// Создаёт первый экземпляр явно заданного локального канала.
    pub fn bind_with_name(
        name: &str,
        acl: PipeAcl,
        max_instances: u32,
    ) -> Result<Self, IpcServerError> {
        Self::bind_with_name_limits(name, acl, max_instances, PipeLimits::default())
    }

    /// Создаёт первый экземпляр с явными таймаутами.
    ///
    /// Используется тестами для коротких idle/write таймаутов; production
    /// использует значения `PipeLimits::default`.
    pub fn bind_with_name_limits(
        name: &str,
        acl: PipeAcl,
        max_instances: u32,
        limits: PipeLimits,
    ) -> Result<Self, IpcServerError> {
        validate_pipe_name(name)?;
        if max_instances == 0 {
            return Err(IpcServerError::InvalidConfiguration(
                "max_instances must be greater than zero",
            ));
        }
        let sddl = security_descriptor_sddl(&acl);
        let first = match create_instance(name, &sddl, max_instances, true) {
            Ok(first) => first,
            Err(IpcServerError::Win32 { code, .. })
                if code == ERROR_ACCESS_DENIED || code == ERROR_PIPE_BUSY =>
            {
                return Err(IpcServerError::NameInUse {
                    name: name.to_owned(),
                    code,
                });
            }
            Err(error) => return Err(error),
        };
        let stop_event = Arc::new(EventHandle::new_manual_reset()?);
        Ok(Self {
            name: name.to_owned(),
            acl,
            max_instances,
            limits,
            stop: Arc::new(AtomicBool::new(false)),
            stop_event,
            stats: Arc::new(PipeStats::default()),
            first: Some(first),
        })
    }

    /// Возвращает полное имя канала.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Возвращает handle остановки.
    #[must_use]
    pub fn stop_handle(&self) -> PipeStopHandle {
        PipeStopHandle {
            stop: Arc::clone(&self.stop),
            stop_event: Arc::clone(&self.stop_event),
        }
    }

    /// Возвращает счётчики соединений.
    #[must_use]
    pub fn stats(&self) -> Arc<PipeStats> {
        Arc::clone(&self.stats)
    }

    /// Читает DACL с первого экземпляра канала.
    pub fn dacl(&self) -> Result<PipeDacl, IpcServerError> {
        let handle = self.first.as_ref().ok_or(IpcServerError::NotBound)?;
        read_dacl(handle.raw())
    }

    /// Обслуживает клиентов до остановки.
    ///
    /// Каждый клиент обслуживается отдельным потоком со своим `FrameDecoder`.
    /// Возврат из функции возможен только после `join` всех connection-потоков:
    /// живых handles и потоков после успешной остановки не остаётся.
    pub fn run<F>(self, handler: F) -> Result<(), IpcServerError>
    where
        F: Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync + 'static,
    {
        self.run_until(handler, || false)
    }

    /// Обслуживает клиентов, пока не запрошена остановка.
    ///
    /// `should_stop` проверяется только после того, как ответ на очередной
    /// запрос полностью записан в канал. Так подтверждение shutdown не
    /// теряется: флаг остановки взводится после записи, а не во время
    /// обработки команды.
    pub fn run_until<F, S>(self, handler: F, should_stop: S) -> Result<(), IpcServerError>
    where
        F: Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync + 'static,
        S: Fn() -> bool + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let should_stop = Arc::new(should_stop);
        let stop = Arc::clone(&self.stop);
        let stop_event = Arc::clone(&self.stop_event);
        let mut connections: Vec<JoinHandle<()>> = Vec::new();
        let result = self.accept_loop(&handler, &should_stop, &mut connections);
        // An accept failure must wake the connection threads before they are
        // joined. Otherwise a client that keeps a frame alive below its idle
        // timeout makes run_until block forever and hides the error.
        if result.is_err() {
            stop.store(true, Ordering::Release);
            stop_event.signal();
        }
        for connection in connections {
            let _ = connection.join();
        }
        result
    }

    fn accept_loop<F, S>(
        mut self,
        handler: &Arc<F>,
        should_stop: &Arc<S>,
        connections: &mut Vec<JoinHandle<()>>,
    ) -> Result<(), IpcServerError>
    where
        F: Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync + 'static,
        S: Fn() -> bool + Send + Sync + 'static,
    {
        let sddl = security_descriptor_sddl(&self.acl);
        let mut pending = self.first.take();
        let stats = Arc::clone(&self.stats);

        let max_concurrent = (self.max_instances as usize).clamp(1, MAX_CONCURRENT_CONNECTIONS);
        while !self.stop.load(Ordering::Acquire) {
            reap_finished(connections, &stats);
            while connections.len() >= max_concurrent && !self.stop.load(Ordering::Acquire) {
                // SAFETY: stop_event is valid; wait briefly for a slot or stop signal.
                unsafe {
                    WaitForSingleObject(self.stop_event.raw(), 5);
                }
                reap_finished(connections, &stats);
            }
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            let instance = match pending.take() {
                Some(instance) => instance,
                None => {
                    match create_with_retry(&self.name, &sddl, self.max_instances, &self.stop)? {
                        Some(instance) => instance,
                        None => break,
                    }
                }
            };

            match connect_instance(
                instance.raw(),
                &self.stop,
                self.stop_event.raw(),
                self.limits.poll_interval,
            ) {
                Ok(false) => break,
                Ok(true) => {}
                Err(error) if error.is_client_gone() => continue,
                Err(error) => return Err(error),
            }

            if self.stop.load(Ordering::Acquire) {
                break;
            }

            let handler = Arc::clone(handler);
            let should_stop = Arc::clone(should_stop);
            let stop = Arc::clone(&self.stop);
            let stop_event = Arc::clone(&self.stop_event);
            let acl = self.acl.clone();
            let limits = self.limits;
            let connection_stats = Arc::clone(&stats);
            let spawned = thread::Builder::new()
                .name("adpi-ipc-client".to_owned())
                .spawn(move || {
                    let _active = ActiveConnection::new(connection_stats);
                    serve_connection(
                        instance,
                        &acl,
                        handler.as_ref(),
                        &stop,
                        Some(stop_event.raw()),
                        limits,
                        should_stop.as_ref(),
                    );
                });
            match spawned {
                Ok(handle) => {
                    stats.total.fetch_add(1, Ordering::Relaxed);
                    connections.push(handle);
                }
                Err(error) => {
                    return Err(IpcServerError::Win32 {
                        operation: "CreateThread",
                        code: error.raw_os_error().unwrap_or(0) as u32,
                    })
                }
            }
        }
        Ok(())
    }
}

/// Забирает завершённые connection-потоки, чтобы вектор handles не рос
/// бесконечно в долгоживущей службе.
fn reap_finished(connections: &mut Vec<JoinHandle<()>>, stats: &PipeStats) {
    let mut index = 0;
    while index < connections.len() {
        if connections[index].is_finished() {
            let handle = connections.swap_remove(index);
            let _ = handle.join();
            stats.reaped.fetch_add(1, Ordering::Relaxed);
        } else {
            index += 1;
        }
    }
}

/// Клиент локального named pipe.
pub struct WindowsPipeClient {
    handle: Option<PipeHandle>,
    read_timeout: Duration,
    write_timeout: Duration,
    poll_interval: Duration,
}

impl WindowsPipeClient {
    /// Подключается к каноническому каналу владельца и проверяет, что
    /// подключённый объект действительно принадлежит этому SID.
    pub fn connect(owner_sid: &str) -> Result<Self, IpcServerError> {
        let name = pipe_name(owner_sid)?;
        Self::connect_name_verified(&name, owner_sid)
    }

    /// Подключается к явно заданному имени канала.
    pub fn connect_name(name: &str) -> Result<Self, IpcServerError> {
        Self::connect_name_timeout(name, CLIENT_CONNECT_TIMEOUT)
    }

    /// Подключается с явным таймаутом ожидания экземпляра канала.
    ///
    /// Сервер создаёт следующий экземпляр асинхронно, поэтому короткое окно
    /// ERROR_FILE_NOT_FOUND или ERROR_PIPE_BUSY — нормальная гонка, а не отказ.
    pub fn connect_name_timeout(name: &str, timeout: Duration) -> Result<Self, IpcServerError> {
        validate_pipe_name(name)?;
        let deadline = Instant::now() + timeout;
        loop {
            match connect_raw(name) {
                Ok(handle) => {
                    return Ok(Self {
                        handle: Some(handle),
                        read_timeout: CLIENT_READ_TIMEOUT,
                        write_timeout: CLIENT_WRITE_TIMEOUT,
                        poll_interval: SERVER_POLL_INTERVAL,
                    })
                }
                Err(IpcServerError::Win32 { code, .. })
                    if (code == ERROR_PIPE_BUSY || code == ERROR_FILE_NOT_FOUND)
                        && Instant::now() < deadline =>
                {
                    thread::sleep(CONNECT_RETRY);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Подключается к имени и проверяет owner/DACL канала.
    ///
    /// Клиент никогда не доверяет одному имени: процесс того же пользователя
    /// (или администратор) мог заранее создать pipe с каноническим именем.
    /// Проверка owner + точного набора ACE закрывает такую подмену.
    pub fn connect_name_verified(name: &str, owner_sid: &str) -> Result<Self, IpcServerError> {
        let acl = PipeAcl::new(owner_sid)?;
        let client = Self::connect_name(name)?;
        verify_pipe_security(client.raw()?, &acl)?;
        Ok(client)
    }

    /// Verifies the connected server process against the expected image.
    ///
    /// See the private `verify_server_process` helper below for why the
    /// pipe owner and DACL alone do not identify the server.
    pub fn verify_server_process(
        &self,
        expected_image: &Path,
        require_session_zero: bool,
    ) -> Result<u32, IpcServerError> {
        verify_server_process(self.raw()?, expected_image, require_session_zero)
    }
    /// Задаёт таймауты чтения и записи клиента.
    pub fn set_timeouts(&mut self, read: Duration, write: Duration) {
        self.read_timeout = read;
        self.write_timeout = write;
    }

    /// Пишет сырые байты без проверки границ кадра.
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<(), IpcServerError> {
        write_all(self.raw()?, bytes, self.write_timeout, self.poll_interval)
    }

    /// Отправляет один length-prefixed кадр.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), IpcServerError> {
        decode_frame(frame)?;
        self.write_raw(frame)
    }

    /// Принимает один кадр или закрытие.
    ///
    /// Бюджет чтения — `read_timeout` на весь кадр: заголовок и payload делят
    /// один абсолютный дедлайн, поэтому дробный ответ не продлевает ожидание.
    pub fn recv_frame(&mut self) -> Result<RecvFrame, IpcServerError> {
        self.recv_frame_until(Instant::now() + self.read_timeout)
    }

    /// Принимает один кадр, не выходя за абсолютный `deadline`.
    ///
    /// Заголовок и payload делят один дедлайн, а каждая итерация частичного
    /// чтения ждёт только его остаток. Иначе медленный заголовок и дробный
    /// payload получали бы полный таймаут на каждом шаге и суммарно выходили
    /// за бюджет вызывающего. Истёкший бюджет возвращается как
    /// [`IpcServerError::Timeout`] и никогда не выглядит закрытием канала.
    pub fn recv_frame_until(&mut self, deadline: Instant) -> Result<RecvFrame, IpcServerError> {
        let handle = self.raw()?;
        let poll = self.poll_interval;
        let mut header = [0u8; 4];
        if !read_exact_until(handle, &mut header, deadline, poll)? {
            return Ok(RecvFrame::Closed);
        }
        let length = u32::from_be_bytes(header) as usize;
        if length > MAX_FRAME_SIZE {
            return Err(IpcServerError::Protocol(ProtocolError::FrameTooLarge {
                max: MAX_FRAME_SIZE,
                actual: length,
            }));
        }
        let mut payload = vec![0u8; length];
        if !read_exact_until(handle, &mut payload, deadline, poll)? {
            return Err(IpcServerError::Protocol(ProtocolError::Truncated));
        }
        let mut frame = Vec::with_capacity(4 + length);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&payload);
        Ok(RecvFrame::Frame(frame))
    }

    /// Закрывает клиентский handle; повторный вызов безопасен.
    pub fn close(&mut self) {
        self.handle = None;
    }

    fn raw(&self) -> Result<HANDLE, IpcServerError> {
        self.handle
            .as_ref()
            .map(PipeHandle::raw)
            .ok_or(IpcServerError::NotBound)
    }
}

impl Drop for WindowsPipeClient {
    fn drop(&mut self) {
        self.close();
    }
}

fn serve_connection(
    handle: PipeHandle,
    acl: &PipeAcl,
    handler: &(dyn Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync),
    stop: &AtomicBool,
    stop_event: Option<HANDLE>,
    limits: PipeLimits,
    should_stop: &(dyn Fn() -> bool + Send + Sync),
) {
    let mut decoder = FrameDecoder::new();
    let mut identity: Option<ClientIdentity> = None;
    let mut buffer = vec![0u8; 8 * 1024];
    let mut frame_deadline = Instant::now() + limits.client_idle_timeout;

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let remaining = frame_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let read = match read_some(
            handle.raw(),
            &mut buffer,
            remaining,
            limits.poll_interval,
            Some(stop),
            stop_event,
        ) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let mut chunk: &[u8] = &buffer[..read];
        loop {
            if stop.load(Ordering::Acquire) {
                return;
            }
            match decoder.push(chunk) {
                Ok(Some(payload)) => {
                    chunk = &[];
                    if identity.is_none() {
                        match verify_client(handle.raw(), acl) {
                            Ok(verified) => identity = Some(verified),
                            Err(_) => return,
                        }
                    }
                    let Some(identity) = identity.as_ref() else {
                        return;
                    };
                    let response = handler(&payload, identity);
                    let frame = match encode_frame(&response) {
                        Ok(frame) => frame,
                        Err(_) => return,
                    };
                    // Ответ уже сформирован, поэтому запись не прерывается флагом
                    // остановки: иначе ack на shutdown мог бы потеряться.
                    // Ограничение здесь — только write_timeout.
                    if write_all(
                        handle.raw(),
                        &frame,
                        limits.write_timeout,
                        limits.poll_interval,
                    )
                    .is_err()
                    {
                        return;
                    }
                    // The next frame gets a fresh budget only after the
                    // previous response is on the wire; handler and write
                    // time is not charged to the client.
                    frame_deadline = Instant::now() + limits.client_idle_timeout;
                    if should_stop() {
                        stop.store(true, Ordering::Release);
                        if let Some(evt) = stop_event {
                            // SAFETY: stop_event is owned by PipeServer for the lifetime of all connection threads.
                            unsafe {
                                SetEvent(evt);
                            }
                        }
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }

    // SAFETY: handle ещё жив и принадлежит этому потоку.
    unsafe {
        DisconnectNamedPipe(handle.raw());
    }
}

struct ImpersonationGuard;

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: constructed only after ImpersonateNamedPipeClient succeeds.
        // SDL requirement: abort process if reverting thread impersonation fails.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

fn verify_client(handle: HANDLE, acl: &PipeAcl) -> Result<ClientIdentity, IpcServerError> {
    // SAFETY: handle — подключённый pipe, token закрывается guard-ом, а
    // impersonation всегда снимается RAII-гардом ImpersonationGuard.
    unsafe {
        if ImpersonateNamedPipeClient(handle) == 0 {
            return Err(IpcServerError::win32("ImpersonateNamedPipeClient"));
        }
        let _impersonation = ImpersonationGuard;
        let mut token: HANDLE = null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
        if opened {
            let _token = HandleGuard(token);
            client_identity(token).and_then(|(sid, is_admin)| {
                let is_owner = canonicalize_sid(&sid).as_deref() == Some(acl.owner_sid());
                if is_owner || is_admin {
                    Ok(ClientIdentity {
                        sid,
                        is_owner,
                        is_admin,
                    })
                } else {
                    Err(IpcServerError::ClientRejected(sid))
                }
            })
        } else {
            Err(IpcServerError::win32("OpenThreadToken"))
        }
    }
}

fn client_identity(token: HANDLE) -> Result<(String, bool), IpcServerError> {
    // SAFETY: token принадлежит вызывающему потоку; буфер выровнен под
    // TOKEN_USER и имеет размер, запрошенный GetTokenInformation.
    unsafe {
        let mut length = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
        if length == 0 {
            return Err(IpcServerError::win32("GetTokenInformation"));
        }
        let mut buffer = vec![0u64; (length as usize).div_ceil(size_of::<u64>())];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        ) == 0
        {
            return Err(IpcServerError::win32("GetTokenInformation"));
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let sid = sid_to_string(user.User.Sid)?;

        let administrators = OwnedSid::from_string(adpi_ipc::ADMINISTRATORS_SID)?;
        let mut member = 0i32;
        if CheckTokenMembership(token, administrators.0, &mut member) == 0 {
            return Err(IpcServerError::win32("CheckTokenMembership"));
        }
        Ok((sid, member != 0))
    }
}

fn sid_to_string(sid: PSID) -> Result<String, IpcServerError> {
    // SAFETY: SID валиден для длительности вызова.
    unsafe { crate::acl::sid_to_string(sid) }.map_err(|code| IpcServerError::Win32 {
        operation: "ConvertSidToStringSidW",
        code,
    })
}

fn read_dacl(handle: HANDLE) -> Result<PipeDacl, IpcServerError> {
    // SAFETY: security descriptor и DACL выделяются GetSecurityInfo, читаются
    // до LocalFree и не изменяются.
    unsafe {
        let mut owner: PSID = null_mut();
        let mut group: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut descriptor,
        );
        if status != 0 {
            return Err(IpcServerError::Win32 {
                operation: "GetSecurityInfo",
                code: status,
            });
        }
        let _descriptor = OwnedSecurityDescriptor(descriptor);
        if owner.is_null() {
            return Err(IpcServerError::InvalidConfiguration("pipe has no owner"));
        }
        if dacl.is_null() {
            return Err(IpcServerError::InvalidConfiguration("pipe has no DACL"));
        }
        let owner_sid = sid_to_string(owner)?;

        let parsed = crate::acl::read_win32_acl(dacl).map_err(|error| match error {
            crate::acl::AclParseError::Win32 { operation, code } => {
                IpcServerError::Win32 { operation, code }
            }
            other => IpcServerError::DaclMismatch(format!("invalid pipe DACL: {other}")),
        })?;
        let sids: Vec<String> = parsed
            .aces
            .into_iter()
            .filter_map(|ace| match ace {
                crate::acl::ParsedAce::Allow { sid, .. } => Some(sid),
                crate::acl::ParsedAce::Other { .. } => None,
            })
            .collect();

        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
            return Err(IpcServerError::win32("GetSecurityDescriptorControl"));
        }
        Ok(PipeDacl {
            owner_sid,
            sids,
            ace_count: parsed.ace_count,
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }
}

fn verify_pipe_security(handle: HANDLE, acl: &PipeAcl) -> Result<PipeDacl, IpcServerError> {
    let dacl = read_dacl(handle)?;
    verify_pipe_dacl(&dacl, acl)?;
    Ok(dacl)
}

/// Owned process handle for the server-process check.
struct ProcessGuard(HANDLE);

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcess and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Verifies that the connected pipe server is the process the caller trusts.
///
/// A pipe name is not proof of identity: a process of the same user can create
/// another instance of the canonical name with the same DACL and answer the
/// client. The caller passes the image path taken from the service
/// configuration (never from the environment) and whether the server must run
/// in session 0 like a service. Returns the verified server pid.
///
/// # Errors
///
/// [IpcServerError::ServerProcess] when the server runs in another session or
/// its image differs from the expected one, and a Win32 error when the server
/// process cannot be inspected.
fn verify_server_process(
    handle: HANDLE,
    expected_image: &Path,
    require_session_zero: bool,
) -> Result<u32, IpcServerError> {
    let mut pid = 0u32;
    // SAFETY: the handle is a connected pipe and the output is a valid u32.
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0 {
        return Err(IpcServerError::win32("GetNamedPipeServerProcessId"));
    }
    if pid == 0 {
        return Err(IpcServerError::ServerProcess(
            "the pipe server has no process id".to_owned(),
        ));
    }
    let mut session = 0u32;
    // SAFETY: the handle is a connected pipe and the output is a valid u32.
    // The server's session is read from the pipe itself, so no process handle
    // is needed and a non-elevated client can still check it.
    if unsafe { GetNamedPipeServerSessionId(handle, &mut session) } == 0 {
        return Err(IpcServerError::win32("GetNamedPipeServerSessionId"));
    }
    if require_session_zero && session != 0 {
        return Err(IpcServerError::ServerProcess(format!(
            "pipe server pid {pid} runs in session {session}, not the service session 0"
        )));
    }
    // SAFETY: OpenProcess takes a documented access mask and the pid just read.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        // A normal user cannot open a LocalSystem service process. Session 0
        // already excludes every same-user squatter (it lives in the user
        // session), so an access denial keeps that guarantee instead of
        // breaking status. Without the session requirement nothing is proven.
        // SAFETY: GetLastError takes no arguments.
        let code = unsafe { GetLastError() };
        if require_session_zero && code == ERROR_ACCESS_DENIED {
            return Ok(pid);
        }
        return Err(IpcServerError::Win32 {
            operation: "OpenProcess",
            code,
        });
    }
    let process = ProcessGuard(process);
    let mut buffer = [0u16; 512];
    let mut length = buffer.len() as u32;
    // SAFETY: the process handle is live with query access and the buffer is
    // valid for the declared length.
    if unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err(IpcServerError::win32("QueryFullProcessImageNameW"));
    }
    let image = String::from_utf16_lossy(&buffer[..length as usize]);
    let observed = Path::new(&image);
    if !same_image_path(observed, expected_image) {
        return Err(IpcServerError::ServerProcess(format!(
            "pipe server pid {pid} runs {} but the trusted image is {}",
            observed.display(),
            expected_image.display()
        )));
    }
    Ok(pid)
}

/// Compares two image paths the way Windows does: through their canonical form
/// when both exist, and case-insensitively.
fn same_image_path(left: &Path, right: &Path) -> bool {
    fn canonical(path: &Path) -> std::path::PathBuf {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }
    canonical(left)
        .to_string_lossy()
        .eq_ignore_ascii_case(&canonical(right).to_string_lossy())
}

/// Проверяет объектный owner и точный DACL канала против политики владельца.
///
/// Поле Owner не обязано совпадать с SID из DACL: служба под LocalSystem
/// создаёт объект с owner SYSTEM, но DACL всё равно разрешает только
/// пользователя и Administrators. Поэтому owner принимается, если это
/// ожидаемый пользовательский SID или доверенный сервисный владелец
/// (`TRUSTED_PIPE_OBJECT_OWNER_SIDS`); остальные SID, включая чужих
/// пользователей, группы и виртуальные сервисные аккаунты, отклоняются.
///
/// Проверка идёт по security descriptor, а не по одному списку SID: DACL
/// обязан быть защищён, число записей — совпадать с числом собранных
/// allow-ACE, а набор SID — с политикой. Поэтому дополнительный deny, audit
/// или object ACE не может спрятаться за совпавшим набором разрешённых SID.
/// Маски доступа не сравниваются побайтно: проверяются тип ACE (только
/// `ACCESS_ALLOWED_ACE_TYPE`) и SID каждой записи. Любой другой тип ACE —
/// ошибка, потому что его права не проверяются.
pub fn verify_pipe_dacl(dacl: &PipeDacl, acl: &PipeAcl) -> Result<(), IpcServerError> {
    let owner = canonicalize_sid(&dacl.owner_sid);
    let expected_owner = canonicalize_sid(acl.owner_sid());
    let owner_is_user = owner.is_some() && owner == expected_owner;
    if !owner_is_user {
        let trusted = owner.as_deref().is_some_and(is_trusted_pipe_object_owner);
        if !trusted {
            return Err(IpcServerError::DaclMismatch(format!(
                "pipe object owner is {}, expected the user {} or a trusted service owner",
                dacl.owner_sid,
                acl.owner_sid()
            )));
        }
    }
    if !dacl.protected {
        return Err(IpcServerError::DaclMismatch(
            "pipe DACL is not protected from inheritance".to_owned(),
        ));
    }

    if usize::try_from(dacl.ace_count) != Ok(dacl.sids.len()) {
        return Err(IpcServerError::DaclMismatch(format!(
            "pipe DACL has {} ACE entries but only {} allowed ACEs; deny, audit and object ACEs are not accepted",
            dacl.ace_count,
            dacl.sids.len()
        )));
    }

    let mut expected: Vec<&str> = acl.allowed_sids();
    expected.sort_unstable();
    let mut actual: Vec<&str> = dacl.sids.iter().map(String::as_str).collect();
    actual.sort_unstable();
    if expected != actual {
        return Err(IpcServerError::DaclMismatch(format!(
            "pipe DACL allows {:?}, expected {:?}",
            dacl.sids,
            acl.allowed_sids()
        )));
    }
    Ok(())
}

/// Проверяет, что явный SID владельца — пользовательский аккаунт.
///
/// Установщик может записать в owner.sid групповой SID; тогда канал был бы
/// открыт целой группе. Windows-слой разрешает SID через LookupAccountSidW и
/// принимает только SidTypeUser; ненайденный или групповой SID — fail-closed.
pub fn validate_owner_is_user_sid(sid: &str) -> Result<(), IpcServerError> {
    let owned = OwnedSid::from_string(sid)?;
    let mut name = [0u16; 1024];
    let mut name_len = name.len() as u32;
    let mut domain = [0u16; 1024];
    let mut domain_len = domain.len() as u32;
    let mut use_type: SID_NAME_USE = 0;

    // SAFETY: SID живёт в guard-е, буферы имени и домена принадлежат этому
    // вызову, длины переданы корректно.
    let converted = unsafe {
        LookupAccountSidW(
            null(),
            owned.0,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_type,
        )
    };
    if converted == 0 {
        return Err(IpcServerError::win32("LookupAccountSidW"));
    }
    if use_type != SidTypeUser {
        return Err(IpcServerError::NotUserSid(
            canonicalize_sid(sid).unwrap_or_else(|| sid.to_owned()),
        ));
    }
    Ok(())
}

fn validate_pipe_name(name: &str) -> Result<(), IpcServerError> {
    let Some(rest) = name.strip_prefix(PIPE_NAME_PREFIX) else {
        return Err(IpcServerError::InvalidPipeName(name.to_owned()));
    };
    if rest.is_empty() || rest.contains('\\') || rest.contains('/') || rest.contains("..") {
        return Err(IpcServerError::InvalidPipeName(name.to_owned()));
    }
    Ok(())
}

fn create_instance(
    name: &str,
    sddl: &str,
    max_instances: u32,
    first: bool,
) -> Result<PipeHandle, IpcServerError> {
    let descriptor = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = wide(name);
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: имя NUL-terminated, SECURITY_ATTRIBUTES живёт до конца вызова,
    // дескриптор освобождается после CreateNamedPipeW.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            IO_BUFFER_SIZE,
            IO_BUFFER_SIZE,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(IpcServerError::win32("CreateNamedPipeW"));
    }
    Ok(PipeHandle(handle))
}

fn create_with_retry(
    name: &str,
    sddl: &str,
    max_instances: u32,
    stop: &AtomicBool,
) -> Result<Option<PipeHandle>, IpcServerError> {
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        match create_instance(name, sddl, max_instances, false) {
            Ok(handle) => return Ok(Some(handle)),
            Err(IpcServerError::Win32 { code, .. }) if code == ERROR_PIPE_BUSY => {
                thread::sleep(CONNECT_RETRY);
            }
            Err(error) => return Err(error),
        }
    }
}

fn connect_instance(
    handle: HANDLE,
    stop: &AtomicBool,
    stop_event: HANDLE,
    _poll: Duration,
) -> Result<bool, IpcServerError> {
    let op_event = EventHandle::new_manual_reset()?;
    let mut overlapped = OVERLAPPED {
        hEvent: op_event.raw(),
        ..Default::default()
    };
    // SAFETY: handle — свободный экземпляр pipe, overlapped живёт до завершения
    // операции.
    let connected = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
    if connected != 0 {
        return Ok(true);
    }
    // SAFETY: GetLastError takes no arguments and reads the calling thread's
    // last-error code immediately after ConnectNamedPipe failed.
    let code = unsafe { GetLastError() };
    if code == ERROR_PIPE_CONNECTED {
        return Ok(true);
    }
    if code != ERROR_IO_PENDING {
        return Err(IpcServerError::Win32 {
            operation: "ConnectNamedPipe",
            code,
        });
    }
    match wait_overlapped(
        handle,
        &mut overlapped,
        op_event.raw(),
        None,
        Some(stop),
        Some(stop_event),
        "ConnectNamedPipe",
    ) {
        Ok(_) => Ok(true),
        Err(IpcServerError::Cancelled) => Ok(false),
        Err(error) => Err(error),
    }
}

fn wait_overlapped(
    handle: HANDLE,
    overlapped: &mut OVERLAPPED,
    op_event: HANDLE,
    deadline: Option<Instant>,
    stop: Option<&AtomicBool>,
    stop_event: Option<HANDLE>,
    operation: &'static str,
) -> Result<u32, IpcServerError> {
    loop {
        if stop.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            cancel_overlapped(handle, overlapped);
            return Err(IpcServerError::Cancelled);
        }
        let timeout_ms = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    cancel_overlapped(handle, overlapped);
                    return Err(IpcServerError::Timeout { operation });
                }
                let ms = remaining.as_nanos().div_ceil(1_000_000).max(1);
                u32::try_from(ms).unwrap_or(u32::MAX - 1)
            }
            None => INFINITE,
        };

        let wait_result = if let Some(stop_evt) = stop_event {
            let handles = [op_event, stop_evt];
            // SAFETY: both event handles stay valid for the duration of the wait.
            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) }
        } else {
            // SAFETY: op_event is valid for the duration of the wait.
            unsafe { WaitForSingleObject(op_event, timeout_ms) }
        };

        if wait_result == WAIT_OBJECT_0 {
            let mut transferred = 0u32;
            // SAFETY: overlapped completed on op_event; read result.
            let completed = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 1) };
            if completed != 0 {
                return Ok(transferred);
            }
            // SAFETY: GetLastError takes no arguments and reads the error from GetOverlappedResult.
            let code = unsafe { GetLastError() };
            if code == ERROR_OPERATION_ABORTED {
                return Err(IpcServerError::Cancelled);
            }
            return Err(IpcServerError::Win32 { operation, code });
        }

        if wait_result == WAIT_TIMEOUT && deadline.is_some_and(|d| Instant::now() < d) {
            continue;
        }

        let wait_error = if wait_result != WAIT_OBJECT_0 + 1 && wait_result != WAIT_TIMEOUT {
            // SAFETY: GetLastError takes no arguments and must run before cancel_overlapped
            // overwrites the thread-local error code.
            Some(unsafe { GetLastError() })
        } else {
            None
        };
        cancel_overlapped(handle, overlapped);
        if wait_result == WAIT_OBJECT_0 + 1 || stop.is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(IpcServerError::Cancelled);
        }
        if wait_result == WAIT_TIMEOUT {
            return Err(IpcServerError::Timeout { operation });
        }
        if let Some(code) = wait_error {
            return Err(IpcServerError::Win32 { operation, code });
        }
        return Err(IpcServerError::win32(operation));
    }
}

fn cancel_overlapped(handle: HANDLE, overlapped: &mut OVERLAPPED) {
    // SAFETY: отменяем именно эту операцию; GetOverlappedResult с bWait=1
    // дожидается её завершения, чтобы буфер можно было освободить.
    unsafe {
        CancelIoEx(handle, overlapped);
        let mut transferred = 0u32;
        GetOverlappedResult(handle, overlapped, &mut transferred, 1);
    }
}

fn connect_raw(name: &str) -> Result<PipeHandle, IpcServerError> {
    let name = wide(name);
    // SAFETY: имя NUL-terminated; handle проверяется на INVALID_HANDLE_VALUE.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | SECURITY_IMPERSONATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(IpcServerError::win32("CreateFileW"));
    }
    Ok(PipeHandle(handle))
}

fn read_some(
    handle: HANDLE,
    buffer: &mut [u8],
    timeout: Duration,
    _poll: Duration,
    stop: Option<&AtomicBool>,
    stop_event: Option<HANDLE>,
) -> Result<usize, IpcServerError> {
    let op_event = EventHandle::new_manual_reset()?;
    let mut overlapped = OVERLAPPED {
        hEvent: op_event.raw(),
        ..Default::default()
    };
    let mut read = 0u32;
    // SAFETY: buffer принадлежит вызывающему потоку и достаточен для read.
    let ok = unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(read as usize);
    }
    // SAFETY: GetLastError takes no arguments and reads the error immediately after ReadFile.
    let code = unsafe { GetLastError() };
    if is_eof_code(code) {
        return Ok(0);
    }
    if code != ERROR_IO_PENDING {
        return Err(IpcServerError::Win32 {
            operation: "ReadFile",
            code,
        });
    }
    match wait_overlapped(
        handle,
        &mut overlapped,
        op_event.raw(),
        Some(Instant::now() + timeout),
        stop,
        stop_event,
        "ReadFile",
    ) {
        Ok(transferred) => Ok(transferred as usize),
        Err(IpcServerError::Win32 { code, .. }) if is_eof_code(code) => Ok(0),
        Err(error) => Err(error),
    }
}

/// Читает ровно `buffer.len()` байт, не выходя за абсолютный `deadline`.
///
/// `Ok(false)` — канал закрыт, `Err(Timeout)` — бюджет исчерпан. Каждая
/// итерация пересчитывает остаток от одного и того же дедлайна, поэтому
/// медленный заголовок и дробный payload его не продлевают.
fn read_exact_until(
    handle: HANDLE,
    buffer: &mut [u8],
    deadline: Instant,
    _poll: Duration,
) -> Result<bool, IpcServerError> {
    let mut offset = 0usize;
    let op_event = EventHandle::new_manual_reset()?;
    while offset < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(IpcServerError::Timeout {
                operation: "ReadFile",
            });
        }
        let mut overlapped = OVERLAPPED {
            hEvent: op_event.raw(),
            ..Default::default()
        };
        let mut read = 0u32;
        // SAFETY: диапазон buffer[offset..] валиден и имеет точный размер.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer[offset..].as_mut_ptr(),
                (buffer.len() - offset) as u32,
                &mut read,
                &mut overlapped,
            )
        };
        let read = if ok != 0 {
            read
        } else {
            // SAFETY: GetLastError takes no arguments and reads the error immediately after ReadFile.
            let code = unsafe { GetLastError() };
            if is_eof_code(code) {
                return Ok(false);
            }
            if code != ERROR_IO_PENDING {
                return Err(IpcServerError::Win32 {
                    operation: "ReadFile",
                    code,
                });
            }
            match wait_overlapped(
                handle,
                &mut overlapped,
                op_event.raw(),
                Some(deadline),
                None,
                None,
                "ReadFile",
            ) {
                Ok(transferred) => transferred,
                Err(IpcServerError::Win32 { code, .. }) if is_eof_code(code) => return Ok(false),
                Err(error) => return Err(error),
            }
        };
        if read == 0 {
            return Ok(false);
        }
        offset += read as usize;
    }
    Ok(true)
}

fn write_all(
    handle: HANDLE,
    mut bytes: &[u8],
    timeout: Duration,
    _poll: Duration,
) -> Result<(), IpcServerError> {
    // One absolute budget for the whole frame: a peer that reads a byte at
    // a time must not refresh the timeout on every partial write.
    let deadline = Instant::now() + timeout;
    let op_event = EventHandle::new_manual_reset()?;
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            return Err(IpcServerError::Timeout {
                operation: "WriteFile",
            });
        }
        let mut overlapped = OVERLAPPED {
            hEvent: op_event.raw(),
            ..Default::default()
        };
        let mut written = 0u32;
        // SAFETY: bytes указывает на валидный срез; handle — открытый pipe.
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                &mut overlapped,
            )
        };
        let written = if ok != 0 {
            written
        } else {
            // SAFETY: GetLastError takes no arguments and reads the error immediately after WriteFile.
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(IpcServerError::Win32 {
                    operation: "WriteFile",
                    code,
                });
            }
            wait_overlapped(
                handle,
                &mut overlapped,
                op_event.raw(),
                Some(deadline),
                None,
                None,
                "WriteFile",
            )?
        };
        if written == 0 {
            return Err(IpcServerError::InvalidConfiguration(
                "WriteFile wrote zero bytes",
            ));
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod deadline_tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn test_pipe_name() -> String {
        format!(
            r"\\.\pipe\AdaptiveDPI.{}.unit.{}.{}",
            current_user_sid().expect("current user SID"),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Отдаёт куски одного кадра с паузами.
    ///
    /// Production-сервер пишет кадр одним `write_all`, поэтому медленный
    /// заголовок и дробный payload иначе не воспроизвести: каждая пауза
    /// заставляет клиента начать новую итерацию частичного чтения.
    fn serve_chunks(name: &str, chunks: Vec<(Duration, Vec<u8>)>) -> JoinHandle<()> {
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let sddl = security_descriptor_sddl(&acl);
        let instance = create_instance(name, &sddl, 1, true).expect("instance is created");
        thread::Builder::new()
            .name("adpi-ipc-deadline-peer".to_owned())
            .spawn(move || {
                let stop = AtomicBool::new(false);
                let stop_event = EventHandle::new_manual_reset().expect("stop event");
                connect_instance(
                    instance.raw(),
                    &stop,
                    stop_event.raw(),
                    Duration::from_millis(5),
                )
                .expect("test client connects");
                for (delay, chunk) in chunks {
                    thread::sleep(delay);
                    write_all(
                        instance.raw(),
                        &chunk,
                        Duration::from_secs(1),
                        Duration::from_millis(5),
                    )
                    .expect("chunk is written");
                }
            })
            .expect("peer thread starts")
    }

    /// 4-байтовый заголовок дробится на два куска, payload — на два куска.
    fn dribbled_frame(payload: &[u8], gap: Duration) -> Vec<(Duration, Vec<u8>)> {
        let header = (payload.len() as u32).to_be_bytes();
        vec![
            (Duration::ZERO, header[..2].to_vec()),
            (gap, header[2..].to_vec()),
            (gap, payload[..4].to_vec()),
            (gap, payload[4..].to_vec()),
        ]
    }

    fn expected_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn dribbled_frame_respects_one_absolute_deadline() {
        let payload = b"status: running".to_vec();
        let name = test_pipe_name();
        let peer = serve_chunks(&name, dribbled_frame(&payload, Duration::from_millis(80)));

        let mut client = WindowsPipeClient::connect_name(&name).expect("client connects");
        let budget = Duration::from_millis(150);
        let started = Instant::now();
        let result = client.recv_frame_until(started + budget);
        let elapsed = started.elapsed();

        // Old per-read budgets returned the full frame at ~240 ms: the header
        // and each payload chunk restarted the timer. An expired budget stays a
        // timeout, never a truncated frame and never a closed pipe.
        assert!(
            matches!(
                result,
                Err(IpcServerError::Timeout {
                    operation: "ReadFile"
                })
            ),
            "expected an absolute-deadline timeout, got {result:?}"
        );
        assert!(
            elapsed >= budget,
            "the client must use the whole budget, returned after {elapsed:?}"
        );
        assert!(
            elapsed < budget + Duration::from_millis(50),
            "the deadline is absolute, not per read: {elapsed:?}"
        );
        let _ = peer.join();
    }

    #[test]
    fn normal_recv_frame_still_assembles_a_dribbled_frame() {
        let payload = b"status: running".to_vec();
        let name = test_pipe_name();
        let peer = serve_chunks(&name, dribbled_frame(&payload, Duration::from_millis(20)));

        let mut client = WindowsPipeClient::connect_name(&name).expect("client connects");

        assert_eq!(
            client.recv_frame().expect("frame is read"),
            RecvFrame::Frame(expected_frame(&payload)),
            "the default read timeout must still cover a dribbled frame"
        );
        let _ = peer.join();
    }
}

#[cfg(test)]
mod dacl_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// DACL policy grants plus one deny ACE the collector does not turn into a
    /// grant SID, so only the ACE count can reveal it.
    fn sddl_with_extra_deny_ace(user: &str) -> String {
        format!("D:P(A;;GA;;;{user})(A;;GA;;;BA)(D;;WD;;;WD)")
    }

    #[test]
    fn a_real_pipe_with_an_extra_deny_ace_is_rejected() {
        let user = current_user_sid().expect("current user SID");
        let acl = PipeAcl::new(user.clone()).expect("valid ACL");
        let name = format!(
            r"\\.\pipe\AdaptiveDPI.{user}.dacl.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let instance = create_instance(&name, &sddl_with_extra_deny_ace(&user), 1, true)
            .expect("pipe instance is created");

        let dacl = read_dacl(instance.raw()).expect("DACL is readable");

        assert_eq!(dacl.ace_count, 3, "kernel must return the deny ACE");
        assert_eq!(dacl.sids.len(), 2, "the deny ACE is not a grant SID");
        assert!(
            matches!(
                verify_pipe_dacl(&dacl, &acl),
                Err(IpcServerError::DaclMismatch(_))
            ),
            "a real SDDL DACL with an extra deny ACE must be rejected: {dacl:?}"
        );
    }
}
