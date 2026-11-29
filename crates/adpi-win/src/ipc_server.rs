//! Named pipe сервер и клиент для локального IPC AdaptiveDPI.
//!
//! Канал создаётся только как \\.\pipe\AdaptiveDPI.<SID>. DACL разрешает
//! ровно SID владельца и группу Administrators, наследование ACE запрещено,
//! удалённые клиенты отклоняются флагом PIPE_REJECT_REMOTE_CLIENTS, а после
//! первого кадра сервер дополнительно проверяет impersonation token клиента.
//! Сетевых сокетов и драйверных вызовов здесь нет.

use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use adpi_ipc::{
    decode_frame, encode_frame, AclError, FrameDecoder, PipeAcl, ProtocolError, RecvFrame,
    ADMINISTRATORS_SID, MAX_FRAME_SIZE,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CheckTokenMembership, GetAce, GetAclInformation,
    GetSecurityDescriptorControl, GetTokenInformation, RevertToSelf, TokenUser, ACCESS_ALLOWED_ACE,
    ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR_CONTROL, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IMPERSONATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

/// Префикс канала. Полное имя добавляет SID владельца.
pub const PIPE_PREFIX: &str = r"\\.\pipe\AdaptiveDPI.";
/// Число одновременных экземпляров pipe по умолчанию.
pub const DEFAULT_MAX_INSTANCES: u32 = 8;

const CONNECT_RETRY: Duration = Duration::from_millis(5);
const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_BUFFER_SIZE: u32 = (MAX_FRAME_SIZE as u32) + 4;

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
    /// Ошибка протокола.
    Protocol(ProtocolError),
    /// Клиент не прошёл проверку владельца.
    ClientRejected(String),
    /// Pipe ещё не создан или уже закрыт.
    NotBound,
}

impl IpcServerError {
    /// Returns true when a client connected and disconnected before the server
    /// finished ConnectNamedPipe; that is a normal race, not a server failure.
    fn is_client_gone(&self) -> bool {
        matches!(
            self,
            Self::Win32 { code, .. } if *code == ERROR_NO_DATA || *code == ERROR_BROKEN_PIPE
        )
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
            Self::Protocol(error) => write!(f, "pipe protocol error: {error}"),
            Self::ClientRejected(sid) => write!(f, "pipe client {sid} is not allowed"),
            Self::NotBound => f.write_str("pipe server is not bound"),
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

/// DACL, прочитанный с реального pipe handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeDacl {
    /// SID разрешённых ACE в порядке DACL.
    pub sids: Vec<String>,
    /// Число ACE.
    pub ace_count: u32,
    /// Защищён ли DACL от наследования.
    pub protected: bool,
}

/// Возвращает каноническое имя канала для SID владельца.
pub fn pipe_name(owner_sid: &str) -> Result<String, IpcServerError> {
    let acl = PipeAcl::new(owner_sid)?;
    Ok(format!("{PIPE_PREFIX}{}", acl.owner_sid()))
}

/// Строит protected DACL только для владельца и Administrators.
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
/// В обычном пользовательском процессе это SID владельца. При запуске из
/// LocalSystem установщик обязан передать SID интерактивного пользователя
/// явно; это записано в отчёте как runtime gate.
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

// HANDLE is a raw pointer, but the pipe handle has a single owner and is only
// moved to the connection thread that serves it.
unsafe impl Send for PipeHandle {}

/// Разделяемый handle остановки сервера.
#[derive(Clone, Debug)]
pub struct PipeStopHandle {
    name: String,
    stop: Arc<AtomicBool>,
}

impl PipeStopHandle {
    /// Взводит остановку и будит ConnectNamedPipe временным клиентом.
    pub fn request(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = connect_raw(&self.name);
    }
}

/// Named pipe сервер с ACL владельца и Administrators.
pub struct PipeServer {
    name: String,
    acl: PipeAcl,
    max_instances: u32,
    stop: Arc<AtomicBool>,
    first: Option<PipeHandle>,
}

impl PipeServer {
    /// Создаёт первый экземпляр канонического канала.
    pub fn bind(acl: PipeAcl, max_instances: u32) -> Result<Self, IpcServerError> {
        let name = pipe_name(acl.owner_sid())?;
        Self::bind_with_name(&name, acl, max_instances)
    }

    /// Создаёт первый экземпляр явно заданного локального канала.
    ///
    /// Используется тестами для уникальных имён и диагностикой; production
    /// путь всегда идёт через bind с каноническим именем.
    pub fn bind_with_name(
        name: &str,
        acl: PipeAcl,
        max_instances: u32,
    ) -> Result<Self, IpcServerError> {
        validate_pipe_name(name)?;
        if max_instances == 0 {
            return Err(IpcServerError::InvalidConfiguration(
                "max_instances must be greater than zero",
            ));
        }
        let sddl = security_descriptor_sddl(&acl);
        let first = create_instance(name, &sddl, max_instances, true)?;
        Ok(Self {
            name: name.to_owned(),
            acl,
            max_instances,
            stop: Arc::new(AtomicBool::new(false)),
            first: Some(first),
        })
    }

    /// Возвращает полное имя канала.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Возвращает handle, который будит и останавливает сервер.
    #[must_use]
    pub fn stop_handle(&self) -> PipeStopHandle {
        PipeStopHandle {
            name: self.name.clone(),
            stop: Arc::clone(&self.stop),
        }
    }

    /// Читает DACL с первого экземпляра канала.
    pub fn dacl(&self) -> Result<PipeDacl, IpcServerError> {
        let handle = self.first.as_ref().ok_or(IpcServerError::NotBound)?;
        read_dacl(handle.raw())
    }

    /// Обслуживает клиентов до остановки.
    ///
    /// Каждое соединение обслуживается отдельным потоком и имеет собственный
    /// FrameDecoder, поэтому частичный кадр одного клиента не влияет на
    /// другого. Освобождение pipe handles выполняет Drop после join.
    pub fn run<F>(mut self, handler: F) -> Result<(), IpcServerError>
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        let sddl = security_descriptor_sddl(&self.acl);
        let handler = Arc::new(handler);
        let active = Arc::new(AtomicUsize::new(0));
        let mut pending = self.first.take();

        while !self.stop.load(Ordering::Acquire) {
            let instance = match pending.take() {
                Some(instance) => instance,
                None => {
                    match create_with_retry(&self.name, &sddl, self.max_instances, &self.stop)? {
                        Some(instance) => instance,
                        None => break,
                    }
                }
            };

            match connect_instance(instance.raw()) {
                Ok(()) => {}
                Err(error) => {
                    if self.stop.load(Ordering::Acquire) {
                        break;
                    }
                    if error.is_client_gone() {
                        continue;
                    }
                    return Err(error);
                }
            }
            if self.stop.load(Ordering::Acquire) {
                break;
            }

            active.fetch_add(1, Ordering::AcqRel);
            let handler = Arc::clone(&handler);
            let stop = Arc::clone(&self.stop);
            let acl = self.acl.clone();
            let guard = ActiveGuard(Arc::clone(&active));
            let spawned = thread::Builder::new()
                .name("adpi-ipc-client".to_owned())
                .spawn(move || {
                    let _active = guard;
                    serve_connection(instance, &acl, handler.as_ref(), &stop);
                });
            if let Err(error) = spawned {
                active.fetch_sub(1, Ordering::AcqRel);
                return Err(IpcServerError::Win32 {
                    operation: "CreateThread",
                    code: error.raw_os_error().unwrap_or(0) as u32,
                });
            }
        }

        // Give connection threads a bounded chance to close their own handles.
        let deadline = Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(CONNECT_RETRY);
        }
        Ok(())
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Клиент локального named pipe.
pub struct WindowsPipeClient {
    handle: Option<PipeHandle>,
}

impl WindowsPipeClient {
    /// Подключается к каноническому каналу владельца.
    pub fn connect(owner_sid: &str) -> Result<Self, IpcServerError> {
        let name = pipe_name(owner_sid)?;
        Self::connect_name(&name)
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

    /// Пишет сырые байты без проверки границ кадра.
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<(), IpcServerError> {
        write_all(self.raw()?, bytes)
    }

    /// Отправляет один length-prefixed кадр.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), IpcServerError> {
        decode_frame(frame)?;
        self.write_raw(frame)
    }

    /// Принимает один кадр или закрытие.
    pub fn recv_frame(&mut self) -> Result<RecvFrame, IpcServerError> {
        let handle = self.raw()?;
        let mut header = [0u8; 4];
        if !read_exact(handle, &mut header)? {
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
        if !read_exact(handle, &mut payload)? {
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
    handler: &(dyn Fn(&[u8]) -> Vec<u8> + Send + Sync),
    stop: &AtomicBool,
) {
    let mut decoder = FrameDecoder::new();
    let mut verified = false;
    let mut buffer = vec![0u8; 8 * 1024];

    loop {
        let read = match read_some(handle.raw(), &mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let mut chunk: &[u8] = &buffer[..read];
        loop {
            match decoder.push(chunk) {
                Ok(Some(payload)) => {
                    chunk = &[];
                    if !verified {
                        if verify_client(handle.raw(), acl).is_err() {
                            return;
                        }
                        verified = true;
                    }
                    let response = handler(&payload);
                    let frame = match encode_frame(&response) {
                        Ok(frame) => frame,
                        Err(_) => return,
                    };
                    if write_all(handle.raw(), &frame).is_err() {
                        return;
                    }
                    if stop.load(Ordering::Acquire) {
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

fn verify_client(handle: HANDLE, acl: &PipeAcl) -> Result<String, IpcServerError> {
    // SAFETY: handle — подключённый pipe, token закрывается guard-ом, а
    // impersonation всегда снимается RevertToSelf.
    unsafe {
        if ImpersonateNamedPipeClient(handle) == 0 {
            return Err(IpcServerError::win32("ImpersonateNamedPipeClient"));
        }
        let mut token: HANDLE = null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
        let result = if opened {
            let _token = HandleGuard(token);
            client_identity(token).and_then(|(sid, admin)| {
                if acl.allows(&sid) || (admin && acl.allows(acl.administrators_sid())) {
                    Ok(sid)
                } else {
                    Err(IpcServerError::ClientRejected(sid))
                }
            })
        } else {
            Err(IpcServerError::win32("OpenThreadToken"))
        };
        RevertToSelf();
        result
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

        let administrators = OwnedSid::from_string(ADMINISTRATORS_SID)?;
        let mut member = 0i32;
        if CheckTokenMembership(token, administrators.0, &mut member) == 0 {
            return Err(IpcServerError::win32("CheckTokenMembership"));
        }
        Ok((sid, member != 0))
    }
}

fn sid_to_string(sid: PSID) -> Result<String, IpcServerError> {
    let mut raw = null_mut();
    // SAFETY: SID валиден для длительности вызова, строка освобождается ниже.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut raw) == 0 {
            return Err(IpcServerError::win32("ConvertSidToStringSidW"));
        }
        let mut length = 0usize;
        while *raw.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(raw, length));
        LocalFree(raw.cast::<c_void>() as HLOCAL);
        Ok(value)
    }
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
            DACL_SECURITY_INFORMATION,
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
        if dacl.is_null() {
            return Err(IpcServerError::InvalidConfiguration("pipe has no DACL"));
        }

        let mut info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        if GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return Err(IpcServerError::win32("GetAclInformation"));
        }

        let mut sids = Vec::new();
        for index in 0..info.AceCount {
            let mut ace: *mut c_void = null_mut();
            if GetAce(dacl, index, &mut ace) == 0 {
                return Err(IpcServerError::win32("GetAce"));
            }
            let ace = &*(ace.cast::<ACCESS_ALLOWED_ACE>());
            if u32::from(ace.Header.AceType) == ACCESS_ALLOWED_ACE_TYPE {
                let sid = std::ptr::addr_of!(ace.SidStart).cast::<c_void>() as PSID;
                sids.push(sid_to_string(sid)?);
            }
        }

        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
            return Err(IpcServerError::win32("GetSecurityDescriptorControl"));
        }
        Ok(PipeDacl {
            sids,
            ace_count: info.AceCount,
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }
}

fn validate_pipe_name(name: &str) -> Result<(), IpcServerError> {
    let Some(rest) = name.strip_prefix(PIPE_PREFIX) else {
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
    let open_mode = if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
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

fn connect_instance(handle: HANDLE) -> Result<(), IpcServerError> {
    // SAFETY: handle — свободный экземпляр pipe, созданный этим сервером.
    let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
    if connected != 0 {
        return Ok(());
    }
    let code = unsafe { GetLastError() };
    if code == ERROR_PIPE_CONNECTED {
        Ok(())
    } else {
        Err(IpcServerError::Win32 {
            operation: "ConnectNamedPipe",
            code,
        })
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
            FILE_ATTRIBUTE_NORMAL | SECURITY_IMPERSONATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(IpcServerError::win32("CreateFileW"));
    }
    Ok(PipeHandle(handle))
}

fn read_some(handle: HANDLE, buffer: &mut [u8]) -> Result<usize, IpcServerError> {
    let mut read = 0u32;
    // SAFETY: buffer принадлежит вызывающему потоку и достаточен для read.
    let ok = unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if matches!(code, ERROR_BROKEN_PIPE | ERROR_NO_DATA) {
            return Ok(0);
        }
        return Err(IpcServerError::Win32 {
            operation: "ReadFile",
            code,
        });
    }
    Ok(read as usize)
}

fn read_exact(handle: HANDLE, buffer: &mut [u8]) -> Result<bool, IpcServerError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let mut read = 0u32;
        // SAFETY: диапазон buffer[offset..] валиден и имеет точный размер.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer[offset..].as_mut_ptr(),
                (buffer.len() - offset) as u32,
                &mut read,
                null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if matches!(code, ERROR_BROKEN_PIPE | ERROR_NO_DATA) {
                return Ok(false);
            }
            return Err(IpcServerError::Win32 {
                operation: "ReadFile",
                code,
            });
        }
        if read == 0 {
            return Ok(false);
        }
        offset += read as usize;
    }
    Ok(true)
}

fn write_all(handle: HANDLE, mut bytes: &[u8]) -> Result<(), IpcServerError> {
    while !bytes.is_empty() {
        let mut written = 0u32;
        // SAFETY: bytes указывает на валидный срез; handle — открытый pipe.
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(IpcServerError::win32("WriteFile"));
        }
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
