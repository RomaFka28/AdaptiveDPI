//! Транспортный контракт и детерминированная in-memory реализация.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::proto::ProtocolError;

/// Локальный транспорт кадров.
pub trait IpcTransport {
    /// Отправляет один кадр.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError>;
    /// Принимает следующий кадр; None означает штатное закрытие.
    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, ProtocolError>;
    /// Закрывает локальную сторону транспорта.
    fn close(&mut self);
}

/// In-memory транспорт для integration-тестов.
#[derive(Debug)]
pub struct MemoryTransport {
    inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    closed: bool,
}

impl MemoryTransport {
    /// Отправляет кадр через trait-контракт.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        IpcTransport::send_frame(self, frame)
    }

    /// Принимает кадр через trait-контракт.
    pub fn recv(&mut self) -> Result<Option<Vec<u8>>, ProtocolError> {
        IpcTransport::recv_frame(self)
    }

    /// Закрывает транспорт.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Создаёт изолированную пару клиент/сервер.
    #[must_use]
    pub fn pair() -> (Self, Self) {
        let to_server = Arc::new(Mutex::new(VecDeque::new()));
        let to_client = Arc::new(Mutex::new(VecDeque::new()));
        (
            Self {
                inbound: Arc::clone(&to_client),
                outbound: Arc::clone(&to_server),
                closed: false,
            },
            Self {
                inbound: to_server,
                outbound: to_client,
                closed: false,
            },
        )
    }
}

impl IpcTransport for MemoryTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        if self.closed {
            return Err(ProtocolError::Closed);
        }
        self.outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(frame.to_vec());
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, ProtocolError> {
        if self.closed {
            return Err(ProtocolError::Closed);
        }
        Ok(self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front())
    }

    fn close(&mut self) {
        self.closed = true;
    }
}
