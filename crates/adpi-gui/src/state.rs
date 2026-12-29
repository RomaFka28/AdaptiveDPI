//! Pure GUI state container and state transitions (headless-testable).

use adpi_ipc::proto::Response;
use serde_json::Value;

use crate::ipc_client::CliAction;
use crate::model::{
    build_ladder, build_pills, build_verdict_board, parse_clash_status, parse_selection_entries,
    parse_status_snapshot, ClashSnapshot, GuiMode, LadderEntry, SelectionEntry, ServiceSnapshot,
    StatusPill, VerdictEntry,
};
use crate::redact::redact_secrets;
use crate::tray::{TrayState, TrayStatusKind};

/// All mutable view state for the AdaptiveDPI desktop GUI.
#[derive(Clone, Debug)]
pub struct GuiState {
    /// Current view mode (`Simple` or `Expert`).
    pub mode: GuiMode,
    /// Whether the last IPC `status` call succeeded.
    pub service_available: bool,
    /// Last IPC or action error message (redacted).
    pub last_error: Option<String>,
    /// Latest parsed service status snapshot.
    pub snapshot: ServiceSnapshot,
    /// Latest parsed Clash Verge integration status.
    pub clash: ClashSnapshot,
    /// Latest domain selection entries from `domains list-selection`.
    pub selection: Vec<SelectionEntry>,
    /// Derived Verdict Board rows for Expert mode.
    pub verdicts: Vec<VerdictEntry>,
    /// Derived strategy Ladder rows for Expert mode.
    pub ladder: Vec<LadderEntry>,
    /// Human-readable label of the most recent user action.
    pub last_action_label: Option<String>,
    /// Output text from the most recent user action (redacted).
    pub last_action_output: Option<String>,
    /// True after "Скопировать отчёт для Issue" writes to clipboard.
    pub issue_report_copied: bool,
    /// True while a background command is in flight.
    pub busy: bool,
    /// Synchronized tray state snapshot.
    pub tray: TrayState,
}

impl Default for GuiState {
    fn default() -> Self {
        let mut state = Self {
            mode: GuiMode::Simple,
            service_available: false,
            last_error: None,
            snapshot: ServiceSnapshot::default(),
            clash: ClashSnapshot::default(),
            selection: Vec::new(),
            verdicts: Vec::new(),
            ladder: Vec::new(),
            last_action_label: None,
            last_action_output: None,
            issue_report_copied: false,
            busy: false,
            tray: TrayState::default(),
        };
        state.refresh_derived();
        state
    }
}

impl GuiState {
    /// Creates a new default GUI state in Simple mode.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Switches explicitly between `Simple` and `Expert`.
    pub fn set_mode(&mut self, mode: GuiMode) {
        self.mode = mode;
    }

    /// Toggles between `Simple` and `Expert`.
    pub fn toggle_mode(&mut self) {
        self.mode = self.mode.toggled();
    }

    /// Computes the four Simple-mode status pills.
    #[must_use]
    pub fn status_pills(&self) -> [StatusPill; 4] {
        build_pills(&self.snapshot, &self.clash, self.service_available)
    }

    /// Returns the label for the single primary button in Simple mode.
    #[must_use]
    pub const fn primary_button_label(&self) -> &'static str {
        if !self.service_available {
            "Старт"
        } else if self.snapshot.paused {
            "Возобновить"
        } else {
            "Пауза"
        }
    }

    /// Returns the `CliAction` triggered by clicking the primary button.
    #[must_use]
    pub const fn primary_action(&self) -> CliAction {
        if !self.service_available || self.snapshot.paused {
            CliAction::Resume
        } else {
            CliAction::Pause
        }
    }

    /// Applies a raw JSON `status` payload.
    pub fn apply_status_json(&mut self, value: &Value) {
        self.service_available = true;
        self.last_error = None;
        self.snapshot = parse_status_snapshot(value);
        self.refresh_derived();
    }

    /// Applies an IPC `Response` returned for `Command::Status`.
    pub fn apply_status_response(&mut self, response: &Response) {
        match &response.result {
            Ok(data) => self.apply_status_json(data),
            Err(err) => self.mark_unavailable(err.message.clone()),
        }
    }

    /// Applies a raw JSON `domains list-selection` payload.
    pub fn apply_selection_json(&mut self, value: &Value) {
        self.selection = parse_selection_entries(value);
        self.refresh_derived();
    }

    /// Applies an IPC `Response` returned for `DomainCommand::ListSelection`.
    pub fn apply_selection_response(&mut self, response: &Response) {
        if let Ok(data) = &response.result {
            self.apply_selection_json(data);
        }
    }

    /// Applies a raw JSON payload from `adpi-cli clash status --json`.
    pub fn apply_clash_status_json(&mut self, value: &Value) {
        self.clash = parse_clash_status(value);
    }

    /// Marks the background service as unavailable without panicking or losing prior mode state.
    pub fn mark_unavailable(&mut self, reason: impl Into<String>) {
        self.service_available = false;
        self.last_error = Some(redact_secrets(&reason.into()));
        self.refresh_derived();
    }

    /// Records the redacted result of a user-initiated action.
    pub fn apply_action_result(&mut self, label: impl Into<String>, output: impl Into<String>) {
        self.last_action_label = Some(label.into());
        self.last_action_output = Some(redact_secrets(&output.into()));
        self.issue_report_copied = false;
    }

    /// Recomputes Verdict Board, Ladder, and TrayState from current snapshot and selection.
    pub fn refresh_derived(&mut self) {
        self.verdicts = build_verdict_board(&self.snapshot, &self.selection);
        self.ladder = build_ladder(&self.verdicts);

        let (status, tooltip) = if !self.service_available {
            (
                TrayStatusKind::Offline,
                "AdaptiveDPI: service unavailable".to_owned(),
            )
        } else if self.snapshot.fatal.is_some() {
            (
                TrayStatusKind::Offline,
                "AdaptiveDPI: pipeline fault".to_owned(),
            )
        } else if self.snapshot.paused {
            (TrayStatusKind::Paused, "AdaptiveDPI: paused".to_owned())
        } else {
            (TrayStatusKind::Active, "AdaptiveDPI: active".to_owned())
        };

        self.tray = TrayState {
            status,
            tooltip,
            is_paused: self.snapshot.paused,
            window_visible: self.tray.window_visible,
        };
    }
}
