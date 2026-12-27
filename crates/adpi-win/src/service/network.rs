//! Сигналы Windows и общее окно стабилизации сети.

use std::sync::atomic::{AtomicBool, Ordering};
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
    interrupted: Option<Arc<AtomicBool>>,
}

impl NetworkEvents {
    pub(super) fn watch(&self, interrupted: Arc<AtomicBool>) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.window.is_some() {
            interrupted.store(true, Ordering::Release);
        }
        pending.interrupted = Some(interrupted);
    }

    /// Запоминает сигнал без выполнения проверки в обработчике.
    pub fn signal(&self, event: NetworkEvent, now: Instant) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(flag) = &pending.interrupted {
            flag.store(true, Ordering::Release);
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

    pub(super) fn take_due(&self, now: Instant) -> Option<NetworkEvent> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending
            .window
            .take_if(|window| now >= window.deadline())
            .map(|window| window.reason)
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
        let interrupted = Arc::new(AtomicBool::new(false));
        events.watch(Arc::clone(&interrupted));
        let now = Instant::now();
        events.signal(NetworkChanged, now);
        assert!(interrupted.swap(false, Ordering::AcqRel));
        assert!(events.take_due(now).is_none());
        events.signal(ResumeFromSleep, now);
        assert!(interrupted.load(Ordering::Acquire));
        assert_eq!(
            events.take_due(now + Duration::from_secs(2)),
            Some(NetworkChanged)
        );
        assert!(events.take_due(now + Duration::from_secs(10)).is_none());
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
