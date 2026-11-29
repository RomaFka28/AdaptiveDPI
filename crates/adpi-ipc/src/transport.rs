//! Транспортный контракт и детерминированная in-memory реализация.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::framing::decode_frame;
use crate::proto::ProtocolError;

/// Интервал опроса транспорта, который не блокируется на чтении.
pub const TRANSPORT_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Результат чтения из транспорта.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecvFrame {
    /// Получен полный length-prefixed кадр.
    Frame(Vec<u8>),
    /// Кадр пока не готов; это не закрытие.
    WouldBlock,
    /// Одна из сторон закрыта.
    Closed,
}

impl RecvFrame {
    /// Возвращает байты кадра, если он готов.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        match self {
            Self::Frame(frame) => Some(frame),
            Self::WouldBlock | Self::Closed => None,
        }
    }
}

/// Локальный транспорт кадров.
pub trait IpcTransport {
    /// Отправляет один полный length-prefixed кадр.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError>;
    /// Принимает кадр, состояние ожидания или закрытие.
    ///
    /// Реализация не должна блокироваться дольше одного poll-интервала:
    /// отсутствие кадра выражается через [`RecvFrame::WouldBlock`].
    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError>;
    /// Закрывает обе стороны пары.
    fn close(&mut self);

    /// Принимает кадр, не блокируясь дольше `deadline`.
    ///
    /// Реализация по умолчанию опрашивает [`Self::recv_frame`] и возвращает
    /// [`RecvFrame::WouldBlock`], когда бюджет исчерпан: это не ошибка
    /// транспорта, а явный сигнал вызывающему.
    ///
    /// Транспорт, чьё чтение блокируется (реальный named pipe), обязан
    /// переопределить метод и ограничить системный read тем же deadline;
    /// иначе CLI-бюджет не соблюдается.
    fn recv_frame_until(&mut self, deadline: Instant) -> Result<RecvFrame, ProtocolError> {
        loop {
            match self.recv_frame()? {
                RecvFrame::WouldBlock if Instant::now() < deadline => {
                    std::thread::sleep(TRANSPORT_POLL_INTERVAL);
                }
                other => return Ok(other),
            }
        }
    }
}

/// In-memory транспорт для integration-тестов.
#[derive(Debug)]
pub struct MemoryTransport {
    inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    closed: Arc<AtomicBool>,
}

impl MemoryTransport {
    /// Создаёт изолированную пару клиент/сервер.
    #[must_use]
    pub fn pair() -> (Self, Self) {
        let to_server = Arc::new(Mutex::new(VecDeque::new()));
        let to_client = Arc::new(Mutex::new(VecDeque::new()));
        let closed = Arc::new(AtomicBool::new(false));
        (
            Self {
                inbound: Arc::clone(&to_client),
                outbound: Arc::clone(&to_server),
                closed: Arc::clone(&closed),
            },
            Self {
                inbound: to_server,
                outbound: to_client,
                closed,
            },
        )
    }

    /// Отправляет полный кадр через trait-контракт.
    pub fn send(&mut self, frame: impl AsRef<[u8]>) -> Result<(), ProtocolError> {
        IpcTransport::send_frame(self, frame.as_ref())
    }

    /// Принимает кадр/состояние через trait-контракт.
    pub fn recv(&mut self) -> Result<RecvFrame, ProtocolError> {
        IpcTransport::recv_frame(self)
    }

    /// Закрывает транспорт.
    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl IpcTransport for MemoryTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        decode_frame(frame)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(ProtocolError::Closed);
        }
        self.outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(frame.to_vec());
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(RecvFrame::Closed);
        }
        Ok(self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .map_or(RecvFrame::WouldBlock, RecvFrame::Frame))
    }

    fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}
