//! Named-pipe transport for the CLI.

use std::path::Path;
use std::time::Instant;

use adpi_ipc::{IpcTransport, ProtocolError, RecvFrame};
use adpi_service::owner::{resolve_validated_owner_sid, OwnerSidError};
use adpi_win::ipc_server::{current_user_sid, IpcServerError, WindowsPipeClient};

#[derive(Debug)]
enum Target {
    CurrentUser,
    Owner(String),
    Name(String),
}

/// Адаптер production named-pipe клиента к IpcTransport.
///
/// Подключение ленивое: локальные команды и ошибки валидации не требуют
/// запущенной службы. Явный connect_name подключается сразу и используется
/// интеграционными тестами.
pub struct PipeTransport {
    target: Target,
    client: Option<WindowsPipeClient>,
    closed: bool,
    missing_pipe_on_connect: bool,
}

impl PipeTransport {
    /// Подключается к каналу текущего пользователя при первой отправке кадра.
    #[must_use]
    pub fn for_current_user() -> Self {
        Self {
            target: Target::CurrentUser,
            client: None,
            closed: false,
            missing_pipe_on_connect: false,
        }
    }

    /// Подключается к каналу владельца при первой отправке кадра.
    #[must_use]
    pub fn lazy(owner_sid: &str) -> Self {
        Self {
            target: Target::Owner(owner_sid.to_owned()),
            client: None,
            closed: false,
            missing_pipe_on_connect: false,
        }
    }

    /// Сразу подключается к явному имени канала.
    pub fn connect_name(name: &str) -> Result<Self, IpcServerError> {
        Ok(Self {
            target: Target::Name(name.to_owned()),
            client: Some(WindowsPipeClient::connect_name(name)?),
            closed: false,
            missing_pipe_on_connect: false,
        })
    }

    /// Возвращает SID владельца, если транспорт на него настроен.
    ///
    /// Нужен диагностике и тестам: имя канала вычисляется только из SID
    /// через LocalEndpoint, а не собирается вручную.
    #[must_use]
    pub fn owner_sid(&self) -> Option<&str> {
        match &self.target {
            Target::Owner(sid) => Some(sid),
            Target::CurrentUser | Target::Name(_) => None,
        }
    }

    /// Reports whether the initial connection failed because the pipe was absent.
    #[must_use]
    pub fn missing_pipe_on_connect(&self) -> bool {
        self.missing_pipe_on_connect
    }

    fn client(&mut self) -> Result<&mut WindowsPipeClient, IpcServerError> {
        if self.closed {
            return Err(IpcServerError::NotBound);
        }
        if self.client.is_none() {
            self.missing_pipe_on_connect = false;
            let connection = match &self.target {
                Target::CurrentUser => WindowsPipeClient::connect(&current_user_sid()?),
                Target::Owner(owner_sid) => WindowsPipeClient::connect(owner_sid),
                Target::Name(name) => WindowsPipeClient::connect_name(name),
            };
            let client = connection.map_err(|error| {
                if matches!(&self.target, Target::CurrentUser | Target::Owner(_))
                    && error.is_missing_pipe()
                {
                    self.missing_pipe_on_connect = is_pipe_absent(&error);
                    IpcServerError::NotBound
                } else {
                    error
                }
            })?;
            // The canonical pipe name is predictable: a same-user process can
            // serve another instance with the same DACL. Only the real service
            // pipe is pinned, by the image path the SCM records and session 0;
            // an explicit name is the test seam.
            if matches!(&self.target, Target::CurrentUser | Target::Owner(_)) {
                let image =
                    adpi_win::service_manager_windows::service_image_path().map_err(|error| {
                        IpcServerError::ServerProcess(format!(
                            "cannot read the service image path: {error}"
                        ))
                    })?;
                client.verify_server_process(&image, true)?;
            }
            self.client = Some(client);
        }
        self.client.as_mut().ok_or(IpcServerError::NotBound)
    }
}

/// Создаёт транспорт для канала, которым владеет настроенный пользователь.
///
/// Приоритет источников совпадает со службой (adpi_service::owner):
/// ADPI_OWNER_SID -> доверенный owner.sid -> SID текущего процесса. SID
/// проверяется до создания транспорта, поэтому ошибка конфигурации не
/// превращается в молчаливое подключение к чужому каналу.
///
/// # Errors
///
/// SID не разрешён, файл owner.sid не прошёл проверку доверия, или SID
/// процесса недоступен.
pub fn owner_transport(
    program_data: Option<&Path>,
    explicit: Option<&str>,
) -> Result<PipeTransport, OwnerSidError> {
    let process_sid =
        current_user_sid().map_err(|error| OwnerSidError::Process(error.to_string()))?;
    let owner_sid = resolve_validated_owner_sid(explicit, program_data, &process_sid)?;
    Ok(PipeTransport::lazy(&owner_sid))
}

fn is_pipe_absent(error: &IpcServerError) -> bool {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    matches!(
        error,
        IpcServerError::Win32 {
            operation: "CreateFileW",
            code: ERROR_FILE_NOT_FOUND,
        }
    )
}

fn is_stale_pipe_write_error(error: &IpcServerError) -> bool {
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
    matches!(
        error,
        IpcServerError::Win32 {
            operation: "WriteFile" | "GetOverlappedResult",
            code: ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED,
        }
    )
}

/// Переводит ошибку сервера в устойчивый класс транспорта.
///
/// NotBound остаётся ProtocolError::Closed: локальный закрытый транспорт —
/// это не ошибка канала. Protocol сохраняет исходный вариант протокола, а
/// остальные причины получают стабильный класс, при этом текст ошибки и код
/// Win32 не теряются.
fn protocol_error(error: IpcServerError) -> ProtocolError {
    match error {
        IpcServerError::Protocol(error) => error,
        IpcServerError::NotBound => ProtocolError::Closed,
        IpcServerError::Acl(_) => transport_error("acl", error),
        IpcServerError::DaclMismatch(_) => transport_error("dacl", error),
        IpcServerError::ServerProcess(_) => transport_error("server", error),
        IpcServerError::NotUserSid(_) => transport_error("owner", error),
        IpcServerError::NameInUse { .. } => transport_error("name_in_use", error),
        IpcServerError::ClientRejected(_) => transport_error("client_rejected", error),
        IpcServerError::Cancelled => transport_error("cancelled", error),
        IpcServerError::Timeout { .. } => transport_error("timeout", error),
        IpcServerError::Win32 { .. } => transport_error("win32", error),
        IpcServerError::InvalidPipeName(_) | IpcServerError::InvalidConfiguration(_) => {
            transport_error("protocol", error)
        }
    }
}

fn transport_error(class: &'static str, error: IpcServerError) -> ProtocolError {
    ProtocolError::Transport {
        class,
        message: error.to_string(),
    }
}

impl IpcTransport for PipeTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        let was_connected = self.client.is_some();
        let first_attempt = self.client().and_then(|client| client.send_frame(frame));
        match first_attempt {
            Ok(()) => Ok(()),
            Err(error) if was_connected && is_stale_pipe_write_error(&error) => {
                // The service disconnects idle pipes after SERVER_IDLE_TIMEOUT (30 s),
                // e.g. while `calibrate --ask-apply` waits for interactive user input.
                // Drop the stale handle and reconnect once before sending the frame.
                if let Some(mut old) = self.client.take() {
                    old.close();
                }
                self.client()
                    .and_then(|client| client.send_frame(frame))
                    .map_err(protocol_error)
            }
            Err(error) => {
                if is_stale_pipe_write_error(&error) {
                    if let Some(mut old) = self.client.take() {
                        old.close();
                    }
                }
                Err(protocol_error(error))
            }
        }
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        self.client()
            .and_then(|client| client.recv_frame())
            .map_err(protocol_error)
    }

    fn recv_frame_until(&mut self, deadline: Instant) -> Result<RecvFrame, ProtocolError> {
        // Ленивое подключение идёт первым: клиент сам ограничивает чтение
        // переданным дедлайном и не подменяет таймаут на укороченный.
        let client = self.client().map_err(protocol_error)?;
        match client.recv_frame_until(deadline) {
            Ok(frame) => Ok(frame),
            // Истёкший бюджет — явный WouldBlock, а не закрытие и не
            // Transport: команда могла выполниться, и вызывающий обязан
            // видеть разницу между таймаутом и отказом канала.
            Err(IpcServerError::Timeout { .. }) => Ok(RecvFrame::WouldBlock),
            Err(error) => Err(protocol_error(error)),
        }
    }

    fn close(&mut self) {
        self.closed = true;
        if let Some(client) = self.client.as_mut() {
            client.close();
        }
        self.client = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use adpi_ipc::PipeAcl;
    use adpi_win::ipc_server::{PipeLimits, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES};

    #[test]
    fn send_frame_reconnects_after_server_idle_disconnect() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            r"\\.\pipe\AdaptiveDPI.{}.idle_reconnect.{}.{}",
            current_user_sid().expect("current user SID"),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let limits = PipeLimits {
            client_idle_timeout: Duration::from_millis(80),
            ..PipeLimits::default()
        };
        let server = PipeServer::bind_with_name_limits(&name, acl, DEFAULT_MAX_INSTANCES, limits)
            .expect("pipe is bound");
        let stop: PipeStopHandle = server.stop_handle();
        let thread = thread::spawn(move || {
            let _ = server.run(|request, _| request.to_vec());
        });
        let mut transport = PipeTransport::connect_name(&name).expect("client connects");

        let frame1 = adpi_ipc::encode_frame(b"ping1").expect("encode frame1");
        transport.send_frame(&frame1).expect("send frame1");
        let reply1 = transport
            .recv_frame_until(Instant::now() + Duration::from_secs(2))
            .expect("recv reply1");
        assert_eq!(reply1, RecvFrame::Frame(frame1));

        // Wait longer than client_idle_timeout so the server calls DisconnectNamedPipe.
        thread::sleep(Duration::from_millis(200));

        let frame2 = adpi_ipc::encode_frame(b"ping2").expect("encode frame2");
        transport
            .send_frame(&frame2)
            .expect("send frame2 reconnects after idle disconnect");
        let reply2 = transport
            .recv_frame_until(Instant::now() + Duration::from_secs(2))
            .expect("recv reply2");
        assert_eq!(reply2, RecvFrame::Frame(frame2));

        stop.request();
        let _ = thread.join();
    }

    #[test]
    fn blocking_pipe_read_honors_the_caller_deadline() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            r"\\.\pipe\AdaptiveDPI.{}.deadline.{}.{}",
            current_user_sid().expect("current user SID"),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server =
            PipeServer::bind_with_name(&name, acl, DEFAULT_MAX_INSTANCES).expect("pipe is bound");
        let stop: PipeStopHandle = server.stop_handle();
        let thread = thread::spawn(move || {
            let _ = server.run(|_, _| Vec::new());
        });
        let mut transport = PipeTransport::connect_name(&name).expect("client connects");

        let budget = Duration::from_millis(150);
        let started = Instant::now();
        let frame = transport
            .recv_frame_until(started + budget)
            .expect("deadline read");
        let elapsed = started.elapsed();

        assert_eq!(frame, RecvFrame::WouldBlock);
        assert!(
            elapsed >= budget,
            "the transport must use the caller budget, returned after {elapsed:?}"
        );
        assert!(
            elapsed < budget + Duration::from_millis(250),
            "the deadline must bound the blocking read: {elapsed:?}"
        );
        stop.request();
        let _ = thread.join();
    }

    #[test]
    fn only_a_missing_pipe_open_can_enable_offline_apply() {
        for (operation, code, absent) in [
            ("CreateFileW", 2, true),
            ("CreateFileW", 5, false),
            ("CreateFileW", 231, false),
            ("CreateFileW", 233, false),
            ("ReadFile", 2, false),
        ] {
            assert_eq!(
                is_pipe_absent(&IpcServerError::Win32 { operation, code }),
                absent
            );
        }
        assert!(!is_pipe_absent(&IpcServerError::DaclMismatch("x".into())));
    }

    #[test]
    fn server_errors_keep_their_stable_transport_class() {
        let cases = [
            (IpcServerError::Acl(adpi_ipc::AclError::EmptyOwner), "acl"),
            (IpcServerError::DaclMismatch("x".to_owned()), "dacl"),
            (
                IpcServerError::NotUserSid("S-1-5-32-544".to_owned()),
                "owner",
            ),
            (
                IpcServerError::NameInUse {
                    name: "\\\\.\\pipe\\AdaptiveDPI.x".to_owned(),
                    code: 5,
                },
                "name_in_use",
            ),
            (
                IpcServerError::ClientRejected("S-1-5-21-1".to_owned()),
                "client_rejected",
            ),
            (IpcServerError::Cancelled, "cancelled"),
            (
                IpcServerError::Timeout {
                    operation: "ReadFile",
                },
                "timeout",
            ),
            (
                IpcServerError::Win32 {
                    operation: "ReadFile",
                    code: 109,
                },
                "win32",
            ),
        ];
        for (error, class) in cases {
            match protocol_error(error) {
                ProtocolError::Transport {
                    class: actual,
                    message,
                } => {
                    assert_eq!(actual, class);
                    assert!(!message.is_empty(), "{class} keeps the original text");
                }
                other => panic!("expected a transport error, got {other:?}"),
            }
        }
        assert!(matches!(
            protocol_error(IpcServerError::NotBound),
            ProtocolError::Closed
        ));
    }
}
