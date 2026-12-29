//! Сигналы Windows и общее окно стабилизации сети.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

/// Причина проверки состояния рабочего канала после стабилизации сети.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkEvent {
    /// Windows возобновила работу после сна.
    ResumeFromSleep,
    /// Изменился IP-интерфейс.
    NetworkChanged,
}

use NetworkEvent::NetworkChanged;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationAction {
    CancelPending,
    NewNetwork,
}

/// Одному packet worker достаточно знать самый сильный из ожидающих сигналов.
/// Немедленная отмена не может затереть уже подтверждённую границу окна.
#[derive(Debug, Default)]
pub(crate) struct ObservationInterrupt(AtomicU8);

impl ObservationInterrupt {
    const CANCEL: u8 = 1;
    const CHANGE: u8 = 2;

    fn cancel(&self) {
        self.0.fetch_max(Self::CANCEL, Ordering::Release);
    }

    fn change(&self) {
        self.0.store(Self::CHANGE, Ordering::Release);
    }

    pub(crate) fn take(&self) -> Option<ObservationAction> {
        if self.0.load(Ordering::Acquire) == 0 {
            return None;
        }
        match self.0.swap(0, Ordering::AcqRel) {
            Self::CHANGE => Some(ObservationAction::NewNetwork),
            Self::CANCEL => Some(ObservationAction::CancelPending),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Window {
    first: Instant,
    last: Instant,
    reason: NetworkEvent,
}

impl Window {
    fn deadline(&self) -> Instant {
        (self.last + Duration::from_secs(2)).min(self.first + Duration::from_secs(10))
    }
}

/// Общее окно для уведомлений Windows и сервисного цикла.
#[derive(Debug, Default)]
pub struct NetworkEvents {
    pending: Mutex<Pending>,
}

#[derive(Debug, Default)]
struct Pending {
    window: Option<Window>,
    interrupted: Option<Arc<ObservationInterrupt>>,
}

impl NetworkEvents {
    pub(crate) fn watch(&self, interrupted: Arc<ObservationInterrupt>) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.window.is_some() {
            interrupted.cancel();
        }
        pending.interrupted = Some(interrupted);
    }

    /// Запоминает сигнал без выполнения проверки в обработчике.
    pub fn signal(&self, event: NetworkEvent, now: Instant) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(flag) = &pending.interrupted {
            flag.cancel();
        }
        let window = pending.window.get_or_insert(Window {
            first: now,
            last: now,
            reason: event,
        });
        window.first = window.first.min(now);
        window.last = window.last.max(now);
        if matches!(event, NetworkChanged) {
            window.reason = NetworkChanged;
        }
    }

    pub(crate) fn take_due(&self, now: Instant) -> Option<NetworkEvent> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let reason = pending
            .window
            .take_if(|window| now >= window.deadline())
            .map(|window| window.reason);
        // Уведомление об IP-интерфейсе не идентифицирует сеть. Одно окно
        // может содержать несколько изменений или лишь обновление параметров.
        if matches!(reason, Some(NetworkChanged)) {
            if let Some(flag) = &pending.interrupted {
                flag.change();
            }
        }
        reason
    }
}

/// The SCM thread owns this registration and never cancels from the callback.
pub(super) struct Subscription {
    handle: HANDLE,
    context: *const NetworkEvents,
}

impl Subscription {
    pub(super) fn register(events: Arc<NetworkEvents>) -> Result<Self, String> {
        let context = Arc::into_raw(events);
        let mut handle = std::ptr::null_mut();
        // SAFETY: the raw Arc stays alive through successful cancellation.
        // No initial signal is needed when the service first starts.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                context.cast(),
                0,
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            // SAFETY: registration failed and Windows has no callback to invoke.
            unsafe { drop(Arc::from_raw(context)) };
            return Err(format!("NotifyIpInterfaceChange: {status}"));
        }
        Ok(Self { handle, context })
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: the registration handle is unique and no window lock is held.
        let status = unsafe { CancelMibChangeNotify2(self.handle) };
        if status == ERROR_SUCCESS {
            // SAFETY: cancellation has completed. Release the registration's
            // strong reference only when no callback can still access it.
            unsafe { drop(Arc::from_raw(self.context)) };
        } else {
            // Windows may still call us. Retain the context until process exit.
            eprintln!("CancelMibChangeNotify2: {status}");
        }
    }
}

unsafe extern "system" fn interface_changed(
    context: *const std::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: Subscription registers a non-null Arc pointer and only releases
    // it after the callback has been deregistered.
    let events = unsafe { &*context.cast::<NetworkEvents>() };
    events.signal(NetworkChanged, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;
    use NetworkEvent::ResumeFromSleep;

    #[test]
    fn interface_callback_only_schedules_a_check() {
        let events = Arc::new(NetworkEvents::default());
        let start = Instant::now();
        // SAFETY: the events Arc outlives this call. The row is never dereferenced.
        unsafe {
            interface_changed(Arc::as_ptr(&events).cast(), std::ptr::null(), 0);
        }
        assert!(events.take_due(start).is_none());
        assert_eq!(
            events.take_due(Instant::now() + Duration::from_secs(2)),
            Some(NetworkChanged)
        );
    }

    #[test]
    fn a_network_signal_interrupts_observations_before_the_delayed_check() {
        let events = NetworkEvents::default();
        let interrupted = Arc::new(ObservationInterrupt::default());
        events.watch(Arc::clone(&interrupted));
        let now = Instant::now();
        events.signal(NetworkChanged, now);
        assert_eq!(interrupted.take(), Some(ObservationAction::CancelPending));
        assert!(events.take_due(now).is_none());
        events.signal(ResumeFromSleep, now);
        assert_eq!(interrupted.take(), Some(ObservationAction::CancelPending));
        assert_eq!(
            events.take_due(now + Duration::from_secs(2)),
            Some(NetworkChanged)
        );
        assert!(events.take_due(now + Duration::from_secs(10)).is_none());
        events.signal(ResumeFromSleep, now + Duration::from_secs(11));
        assert_eq!(interrupted.take(), Some(ObservationAction::NewNetwork));
        assert_eq!(interrupted.take(), None);
        assert_eq!(
            events.take_due(now + Duration::from_secs(13)),
            Some(ResumeFromSleep)
        );
        assert_eq!(interrupted.take(), None);
    }

    #[test]
    fn a_continuous_stream_cannot_postpone_the_check_beyond_ten_seconds() {
        let events = NetworkEvents::default();
        let start = Instant::now();
        for seconds in 0..=10 {
            let now = start + Duration::from_secs(seconds);
            events.signal(NetworkChanged, now);
            assert_eq!(events.take_due(now).is_some(), seconds == 10);
        }
        assert!(events.take_due(start + Duration::from_secs(12)).is_none());
    }
}
