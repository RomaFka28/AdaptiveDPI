//! Named-pipe transport for the CLI.

use std::time::{Duration, Instant};

use adpi_ipc::{IpcTransport, ProtocolError, RecvFrame};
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
    write_timeout: Duration,
    closed: bool,
}

impl PipeTransport {
    /// Подключается к каналу текущего пользователя при первой отправке кадра.
    #[must_use]
    pub fn for_current_user() -> Self {
        Self {
            target: Target::CurrentUser,
            client: None,
            write_timeout: Duration::from_secs(5),
            closed: false,
        }
    }

    /// Подключается к каналу владельца при первой отправке кадра.
    #[must_use]
    pub fn lazy(owner_sid: &str) -> Self {
        Self {
            target: Target::Owner(owner_sid.to_owned()),
            client: None,
            write_timeout: Duration::from_secs(5),
            closed: false,
        }
    }

    /// Сразу подключается к явному имени канала.
    pub fn connect_name(name: &str) -> Result<Self, IpcServerError> {
        Ok(Self {
            target: Target::Name(name.to_owned()),
            client: Some(WindowsPipeClient::connect_name(name)?),
            write_timeout: Duration::from_secs(5),
            closed: false,
        })
    }

    fn client(&mut self) -> Result<&mut WindowsPipeClient, IpcServerError> {
        if self.closed {
            return Err(IpcServerError::NotBound);
        }
        if self.client.is_none() {
            let client = match &self.target {
                Target::CurrentUser => WindowsPipeClient::connect(&current_user_sid()?)?,
                Target::Owner(owner_sid) => WindowsPipeClient::connect(owner_sid)?,
                Target::Name(name) => WindowsPipeClient::connect_name(name)?,
            };
            self.client = Some(client);
        }
        self.client.as_mut().ok_or(IpcServerError::NotBound)
    }
}

fn protocol_error(error: IpcServerError) -> ProtocolError {
    match error {
        IpcServerError::Protocol(error) => error,
        _ => ProtocolError::Closed,
    }
}

impl IpcTransport for PipeTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        self.client()
            .and_then(|client| client.send_frame(frame))
            .map_err(protocol_error)
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        self.client()
            .and_then(|client| client.recv_frame())
            .map_err(protocol_error)
    }

    fn recv_frame_until(&mut self, deadline: Instant) -> Result<RecvFrame, ProtocolError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(RecvFrame::WouldBlock);
        }
        let write_timeout = self.write_timeout;
        let client = self.client().map_err(protocol_error)?;
        client.set_timeouts(remaining, write_timeout);
        match client.recv_frame() {
            Ok(frame) => Ok(frame),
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
    use adpi_win::ipc_server::{PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES};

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
        transport
            .client
            .as_mut()
            .expect("connected client")
            .set_timeouts(Duration::from_millis(500), Duration::from_secs(5));

        let started = std::time::Instant::now();
        let frame = transport
            .recv_frame_until(started + Duration::from_millis(150))
            .expect("deadline read");

        assert_eq!(frame, RecvFrame::WouldBlock);
        assert!(started.elapsed() < Duration::from_secs(1));
        stop.request();
        let _ = thread.join();
    }
}
