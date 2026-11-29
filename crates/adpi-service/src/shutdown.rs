//! Кооперативный сигнал остановки сервиса.
//!
//! Сигнал взводится либо командой `shutdown` из IPC, либо остановкой SCM.
//! Потоки сервиса проверяют его без блокировки и завершаются сами; повторный
//! запрос является no-op.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// Разделяемый флаг остановки.
#[derive(Clone, Debug, Default)]
pub struct ShutdownSignal {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl ShutdownSignal {
    /// Создаёт снятый сигнал.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Взводит сигнал. Возвращает true только для первого запроса.
    pub fn request(&self) -> bool {
        let (flag, condition) = &*self.inner;
        let mut requested = flag.lock().unwrap_or_else(PoisonError::into_inner);
        if *requested {
            return false;
        }
        *requested = true;
        condition.notify_all();
        true
    }

    /// Возвращает true, если остановка уже запрошена.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        *self.inner.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ждёт сигнал не дольше `timeout` и возвращает его состояние.
    #[must_use]
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let (flag, condition) = &*self.inner;
        let requested = flag.lock().unwrap_or_else(PoisonError::into_inner);
        let (requested, _) = condition
            .wait_timeout_while(requested, timeout, |requested| !*requested)
            .unwrap_or_else(PoisonError::into_inner);
        *requested
    }
}
