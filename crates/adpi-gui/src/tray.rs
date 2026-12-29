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
