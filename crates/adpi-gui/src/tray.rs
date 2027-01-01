//! Pure system-tray abstraction without `unsafe` or platform tray crate dependencies.

/// Visual status exposed to a system tray implementation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TrayStatusKind {
    /// Service is healthy and actively protecting traffic.
    Active,
    /// Service is paused in maintenance direct mode.
    Paused,
    /// Service IPC is unavailable or faulted.
    Offline,
    /// Status is not yet known.
    #[default]
    Unknown,
}

/// Complete immutable state synchronized to a tray icon and tooltip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayState {
    /// High-level icon state.
    pub status: TrayStatusKind,
    /// Short tooltip text.
    pub tooltip: String,
    /// Whether the pause/resume menu item should show "Resume".
    pub is_paused: bool,
    /// Whether the window is currently visible.
    pub window_visible: bool,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            status: TrayStatusKind::Unknown,
            tooltip: "AdaptiveDPI: connecting...".to_owned(),
            is_paused: false,
            window_visible: true,
        }
    }
}

/// Actions that a tray menu can trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayMenuAction {
    /// Show or focus the main window.
    ShowWindow,
    /// Toggle pause/resume on the service.
    TogglePause,
    /// Switch to Expert diagnostic view.
    OpenExpert,
    /// Copy a redacted Issue report to the clipboard.
    CopyIssueReport,
    /// Exit the GUI application (does not stop the background service).
    Quit,
}

/// Abstract system tray backend.
///
/// The default `NoopTrayController` keeps `crates/adpi-gui` free of `unsafe`
/// code and GNU/MSRV-sensitive Win32 tray dependencies while preserving a clean
/// seam for a future native tray adapter.
pub trait TrayController {
    /// Updates the tray icon state and tooltip.
    fn update(&mut self, state: &TrayState);

    /// Drains pending user menu actions, if any.
    fn poll_action(&mut self) -> Option<TrayMenuAction>;
}

/// Safe no-op tray controller used when no native tray backend is compiled in.
#[derive(Clone, Debug, Default)]
pub struct NoopTrayController {
    last_state: Option<TrayState>,
}

impl NoopTrayController {
    /// Creates a new no-op controller.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently synchronized tray state.
    #[must_use]
    pub fn last_state(&self) -> Option<&TrayState> {
        self.last_state.as_ref()
    }
}

impl TrayController for NoopTrayController {
    fn update(&mut self, state: &TrayState) {
        self.last_state = Some(state.clone());
    }

    fn poll_action(&mut self) -> Option<TrayMenuAction> {
        None
    }
}

/// Safe adapter around `adpi_win::tray::NativeTray` (zero `unsafe` in `adpi-gui`).
#[cfg(windows)]
pub struct WindowsTrayController {
    native: adpi_win::tray::NativeTray,
    events: std::sync::mpsc::Receiver<adpi_win::tray::NativeTrayEvent>,
    last_state: Option<TrayState>,
}

#[cfg(windows)]
impl WindowsTrayController {
    /// Spawns the native Win32 tray icon and returns an error in headless/Session 0 contexts.
    pub fn spawn(initial: &TrayState) -> Result<Self, adpi_win::tray::NativeTrayError> {
        let (native, events) = adpi_win::tray::NativeTray::spawn(to_native_tray_state(initial))?;
        Ok(Self {
            native,
            events,
            last_state: Some(initial.clone()),
        })
    }
}

#[cfg(windows)]
fn to_native_tray_state(state: &TrayState) -> adpi_win::tray::TrayState {
    let status = match state.status {
        TrayStatusKind::Active => adpi_win::tray::NativeTrayStatus::Active,
        TrayStatusKind::Paused => adpi_win::tray::NativeTrayStatus::Paused,
        TrayStatusKind::Offline => adpi_win::tray::NativeTrayStatus::Offline,
        TrayStatusKind::Unknown => adpi_win::tray::NativeTrayStatus::Unknown,
    };
    adpi_win::tray::TrayState {
        status,
        tooltip: state.tooltip.clone(),
        is_paused: state.is_paused,
    }
}

#[cfg(windows)]
fn from_native_tray_event(event: adpi_win::tray::NativeTrayEvent) -> TrayMenuAction {
    match event {
        adpi_win::tray::NativeTrayEvent::ShowWindow => TrayMenuAction::ShowWindow,
        adpi_win::tray::NativeTrayEvent::TogglePause => TrayMenuAction::TogglePause,
        adpi_win::tray::NativeTrayEvent::OpenExpert => TrayMenuAction::OpenExpert,
        adpi_win::tray::NativeTrayEvent::CopyIssueReport => TrayMenuAction::CopyIssueReport,
        adpi_win::tray::NativeTrayEvent::Quit => TrayMenuAction::Quit,
    }
}

#[cfg(windows)]
impl TrayController for WindowsTrayController {
    fn update(&mut self, state: &TrayState) {
        if self.last_state.as_ref() == Some(state) {
            return;
        }
        self.native.update(to_native_tray_state(state));
        self.last_state = Some(state.clone());
    }

    fn poll_action(&mut self) -> Option<TrayMenuAction> {
        self.events.try_recv().ok().map(from_native_tray_event)
    }
}

/// Creates the best available tray controller, falling back to `NoopTrayController`
/// when native tray initialization fails (for example in headless or Session 0 environments).
#[must_use]
pub fn default_tray_controller() -> Box<dyn TrayController> {
    #[cfg(windows)]
    {
        if let Ok(controller) = WindowsTrayController::spawn(&TrayState::default()) {
            return Box::new(controller);
        }
    }
    Box::new(NoopTrayController::new())
}
