//! Named-pipe transport for the CLI.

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
    closed: bool,
}

impl PipeTransport {
    /// Подключается к каналу текущего пользователя при первой отправке кадра.
    #[must_use]
    pub fn for_current_user() -> Self {
        Self {
            target: Target::CurrentUser,
            client: None,
            closed: false,
        }
    }

    /// Подключается к каналу владельца при первой отправке кадра.
    #[must_use]
    pub fn lazy(owner_sid: &str) -> Self {
        Self {
            target: Target::Owner(owner_sid.to_owned()),
            client: None,
            closed: false,
        }
    }

    /// Сразу подключается к явному имени канала.
    pub fn connect_name(name: &str) -> Result<Self, IpcServerError> {
        Ok(Self {
            target: Target::Name(name.to_owned()),
            client: Some(WindowsPipeClient::connect_name(name)?),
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

    fn close(&mut self) {
        self.closed = true;
        if let Some(client) = self.client.as_mut() {
            client.close();
        }
        self.client = None;
    }
}
