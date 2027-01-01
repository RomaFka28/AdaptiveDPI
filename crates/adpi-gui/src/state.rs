//! Pure GUI state container and state transitions (headless-testable).

use std::time::Instant;

use adpi_ipc::proto::Response;
use serde_json::Value;

use crate::ipc_client::{CalibrateTarget, CliAction};
use crate::model::{
    build_ladder, build_pills, build_verdict_board, parse_autostart_status, parse_clash_status,
    parse_selection_entries, parse_status_snapshot, parse_update_check, ActionSlot,
    CalibrationComparison, ClashServiceSelection, ClashSnapshot, GuiMode, LadderEntry, NavTab,
    SelectionEntry, ServiceSnapshot, StatusPill, UpdateCheckSnapshot, VerdictEntry, GUI_VERSION,
};
use crate::redact::redact_secrets;
use crate::tray::{TrayState, TrayStatusKind};

/// All mutable view state for the AdaptiveDPI desktop GUI.
#[derive(Clone, Debug)]
pub struct GuiState {
    /// Current view mode (`Simple` or `Expert`).
    pub mode: GuiMode,
    /// Active sidebar navigation tab.
    pub active_tab: NavTab,
    /// When true, Expert Verdict Board shows only active/interesting domains (hiding idle wildcards).
    pub expert_only_active: bool,
    /// Whether the last IPC `status` call succeeded.
    pub service_available: bool,
    /// Timestamp of the last successful `status` snapshot (`B07`).
    pub last_snapshot_at: Option<Instant>,
    /// Last IPC or action error message (redacted).
    pub last_error: Option<String>,
    /// Latest parsed service status snapshot.
    pub snapshot: ServiceSnapshot,
    /// Latest parsed Clash Verge integration status.
    pub clash: ClashSnapshot,
    /// Whether Windows SCM autostart (`DelayedAuto`) is currently enabled.
    pub autostart_enabled: Option<bool>,
    /// Last reported SCM start mode string (e.g. `delayed_auto`, `demand`).
    pub autostart_start_mode: Option<String>,
    /// Last result of checking for AdaptiveDPI updates.
    pub update_check: UpdateCheckSnapshot,
    /// True while the user is confirming uninstall inside the Settings tab.
    pub confirm_uninstall: bool,
    /// Latest domain selection entries from `domains list-selection`.
    pub selection: Vec<SelectionEntry>,
    /// Derived Verdict Board rows for Expert mode.
    pub verdicts: Vec<VerdictEntry>,
    /// Derived strategy Ladder rows for Expert mode.
    pub ladder: Vec<LadderEntry>,
    /// Logical UI section that owns the latest action feedback banner.
    pub last_action_slot: Option<ActionSlot>,
    /// Human-readable label of the most recent user action.
    pub last_action_label: Option<String>,
    /// Short user-friendly summary of the most recent action output (redacted).
    pub last_action_summary: Option<String>,
    /// Output text from the most recent user action (redacted).
    pub last_action_output: Option<String>,
    /// Label of the currently running background operation (shown with a spinner).
    pub active_action: Option<String>,
    /// Optional user-selected Clash Verge `.yaml` profile path.
    pub clash_profile_path: String,
    /// Discovered local Clash Verge `.yaml` profile candidates.
    pub detected_clash_profiles: Vec<String>,
    /// Selected service categories to route through AdaptiveDPI in Clash Verge.
    pub clash_services: ClashServiceSelection,
    /// True once the user has manually toggled a Clash service checkbox in this session.
    pub clash_services_edited: bool,
    /// Selected service target for calibration.
    pub calibrate_target: CalibrateTarget,
    /// Latest parsed calibration before->after comparison (`B04` + `B06`).
    pub last_calibrate_comparison: Option<CalibrationComparison>,
    /// Target of the last completed calibration run (used by Apply button).
    pub last_calibrate_target: Option<CalibrateTarget>,
    /// Currently expanded domain row in the Expert Verdict Board (`B05`).
    pub expanded_verdict_domain: Option<String>,
    /// User-entered domain for custom domain add/remove in Settings (`U02`).
    pub user_domain_input: String,
    /// Validation error message for `user_domain_input`.
    pub user_domain_error: Option<String>,
    /// Status hint shown when the window is closed (service continues in background).
    pub close_notice: Option<String>,
    /// Timestamp when the active background action started (for elapsed timer).
    pub action_started_at: Option<Instant>,
    /// True after "Скопировать отчёт для Issue" writes to clipboard.
    pub issue_report_copied: bool,
    /// When `Some`, shows the Issue report preview modal with the exact text to copy.
    pub issue_report_preview: Option<String>,
    /// User-entered domain for quick single-domain diagnostics on the Overview tab.
    pub diagnose_domain_input: String,
    /// Validation error message for `diagnose_domain_input`.
    pub diagnose_domain_error: Option<String>,
    /// True while a background command is in flight.
    pub busy: bool,
    /// Synchronized tray state snapshot.
    pub tray: TrayState,
}

impl Default for GuiState {
    fn default() -> Self {
        let mut state = Self {
            mode: GuiMode::Simple,
            active_tab: NavTab::Overview,
            expert_only_active: true,
            service_available: false,
            last_snapshot_at: None,
            last_error: None,
            snapshot: ServiceSnapshot::default(),
            clash: ClashSnapshot::default(),
            autostart_enabled: None,
            autostart_start_mode: None,
            update_check: UpdateCheckSnapshot::default(),
            confirm_uninstall: false,
            selection: Vec::new(),
            verdicts: Vec::new(),
            ladder: Vec::new(),
            last_action_slot: None,
            last_action_label: None,
            last_action_summary: None,
            last_action_output: None,
            active_action: None,
            clash_profile_path: String::new(),
            detected_clash_profiles: Vec::new(),
            clash_services: ClashServiceSelection::default(),
            clash_services_edited: false,
            calibrate_target: CalibrateTarget::YouTube,
            last_calibrate_comparison: None,
            last_calibrate_target: None,
            expanded_verdict_domain: None,
            user_domain_input: String::new(),
            user_domain_error: None,
            close_notice: None,
            action_started_at: None,
            issue_report_copied: false,
            issue_report_preview: None,
            diagnose_domain_input: String::new(),
            diagnose_domain_error: None,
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
        self.active_tab = match mode {
            GuiMode::Simple => NavTab::Overview,
            GuiMode::Expert => NavTab::Expert,
        };
    }

    /// Selects a sidebar navigation tab and keeps `mode` synchronized.
    pub fn set_tab(&mut self, tab: NavTab) {
        self.active_tab = tab;
        self.mode = tab.to_gui_mode();
    }

    /// Toggles between `Simple` and `Expert`.
    pub fn toggle_mode(&mut self) {
        self.set_mode(self.mode.toggled());
    }

    /// Computes the four Simple-mode status pills.
    #[must_use]
    pub fn status_pills(&self) -> [StatusPill; 4] {
        build_pills(&self.snapshot, &self.clash, self.service_available)
    }

    /// Returns `true` when the service is auto-paused due to a detected full-tunnel VPN (`B07`).
    #[must_use]
    pub fn is_vpn_auto_paused(&self) -> bool {
        self.service_available
            && self.snapshot.paused
            && (self.snapshot.pause_origin.as_deref() == Some("vpn_auto")
                || self.snapshot.vpn_auto_paused)
    }

    /// Returns `true` when WinDivert or the pipeline reported a fatal/leaked failure (`B07`).
    #[must_use]
    pub fn is_windivert_failed(&self) -> bool {
        self.service_available
            && (self.snapshot.fatal.is_some()
                || self.snapshot.driver_handle.as_deref() == Some("failed_leaked")
                || self.snapshot.windivert.as_deref().is_some_and(|w| {
                    w.eq_ignore_ascii_case("failed") || w.eq_ignore_ascii_case("error")
                }))
    }

    /// Returns `true` when the latest error indicates the service is not installed.
    #[must_use]
    pub fn is_service_not_installed(&self) -> bool {
        if self.service_available {
            return false;
        }
        self.last_error.as_deref().is_some_and(|err| {
            let lower = err.to_ascii_lowercase();
            lower.contains("not installed")
                || lower.contains("не установлен")
                || lower.contains("1060")
                || lower.contains("does not exist as an installed service")
        })
    }

    /// Returns the age of the last successful status snapshot in whole seconds (`B07`).
    #[must_use]
    pub fn snapshot_age_secs(&self, now: Instant) -> Option<u64> {
        self.last_snapshot_at
            .map(|at| now.saturating_duration_since(at).as_secs())
    }

    /// Returns a clear status headline for the Simple mode screen (`B07`).
    #[must_use]
    pub fn service_status_headline(&self) -> &'static str {
        if !self.service_available {
            if self.is_service_not_installed() {
                "Не установлена"
            } else {
                "Служба не запущена"
            }
        } else if self.is_windivert_failed() {
            "Отказ WinDivert"
        } else if self.is_vpn_auto_paused() {
            "Автопауза (обнаружен VPN)"
        } else if self.snapshot.paused {
            "Пауза вручную"
        } else {
            "Работает"
        }
    }

    /// Returns the label for the single primary button in Simple mode.
    #[must_use]
    pub const fn primary_button_label(&self) -> &'static str {
        if !self.service_available {
            "Включить службу"
        } else if self.snapshot.paused {
            "Возобновить защиту"
        } else {
            "Приостановить защиту"
        }
    }

    /// Returns the `CliAction` triggered by clicking the primary button.
    #[must_use]
    pub const fn primary_action(&self) -> CliAction {
        if !self.service_available {
            CliAction::StartService
        } else if self.snapshot.paused {
            CliAction::Resume
        } else {
            CliAction::Pause
        }
    }

    /// Returns the `CliAction` triggered by toggling Windows autostart.
    #[must_use]
    pub const fn autostart_toggle_action(&self) -> CliAction {
        if matches!(self.autostart_enabled, Some(true)) {
            CliAction::AutostartDisable
        } else {
            CliAction::AutostartEnable
        }
    }

    /// Returns whether the `[voice]` UDP contour is reported enabled, disabled, or unknown.
    #[must_use]
    pub fn voice_enabled(&self) -> Option<bool> {
        let raw = self.snapshot.voice_game_state.as_deref()?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "enabled" | "active" | "on" | "healthy" => Some(true),
            "disabled" | "off" | "inactive" => Some(false),
            _ => None,
        }
    }

    /// Returns the `CliAction` triggered by toggling `[voice]` in `service.toml`.
    #[must_use]
    pub fn voice_toggle_action(&self) -> CliAction {
        if matches!(self.voice_enabled(), Some(true)) {
            CliAction::VoiceDisable
        } else {
            CliAction::VoiceEnable
        }
    }

    /// Applies a raw JSON `status` payload.
    pub fn apply_status_json(&mut self, value: &Value) {
        self.service_available = true;
        self.last_snapshot_at = Some(Instant::now());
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
        if !self.clash_services_edited
            && self.clash.patched
            && !self.clash.active_services.is_empty()
        {
            self.clash_services =
                ClashServiceSelection::from_service_names(&self.clash.active_services);
        }
    }

    /// Applies a raw JSON payload from `adpi-cli autostart status --json`.
    pub fn apply_autostart_status_json(&mut self, value: &Value) {
        let (enabled, start_mode) = parse_autostart_status(value);
        self.autostart_enabled = enabled;
        self.autostart_start_mode = start_mode;
    }

    /// Returns the compile-time version of `adpi-gui`.
    #[must_use]
    pub const fn gui_version(&self) -> &'static str {
        GUI_VERSION
    }

    /// Returns `Some((gui_version, service_version))` when the running service version differs from the GUI.
    #[must_use]
    pub fn version_mismatch(&self) -> Option<(&'static str, &str)> {
        if !self.service_available {
            return None;
        }
        let service_ver = self
            .snapshot
            .version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())?;
        (service_ver != GUI_VERSION).then_some((GUI_VERSION, service_ver))
    }

    /// Returns the newer available version if an update is available relative to GUI or service.
    #[must_use]
    pub fn available_update_version(&self) -> Option<&str> {
        self.update_check
            .available_update_version(self.gui_version(), self.snapshot.version.as_deref())
    }

    /// Applies a raw JSON payload from `adpi-cli update --check --json`.
    pub fn apply_update_check_json(&mut self, raw: &str) {
        if let Some(snapshot) = parse_update_check(raw) {
            self.update_check = snapshot;
        }
    }

    /// Marks the background service as unavailable without panicking or losing prior mode state.
    pub fn mark_unavailable(&mut self, reason: impl Into<String>) {
        self.service_available = false;
        self.last_error = Some(redact_secrets(&reason.into()));
        self.refresh_derived();
    }

    /// Records the redacted result of a user-initiated action.
    pub fn apply_action_result(&mut self, label: impl Into<String>, output: impl Into<String>) {
        self.apply_action_result_with_summary(label, None, output);
    }

    /// Records the redacted result of a user-initiated action tagged with its target [`ActionSlot`].
    pub fn apply_action_result_in_slot(
        &mut self,
        slot: ActionSlot,
        label: impl Into<String>,
        output: impl Into<String>,
    ) {
        self.apply_action_result_with_summary_in_slot(slot, label, None, output);
    }

    /// Records the redacted result and optional user-friendly summary of a user-initiated action.
    pub fn apply_action_result_with_summary(
        &mut self,
        label: impl Into<String>,
        summary: Option<String>,
        output: impl Into<String>,
    ) {
        self.last_action_slot = None;
        self.last_action_label = Some(label.into());
        self.last_action_summary = summary.map(|s| redact_secrets(&s));
        self.last_action_output = Some(redact_secrets(&output.into()));
        self.issue_report_copied = false;
    }

    /// Records the redacted result, optional summary, and owning [`ActionSlot`].
    pub fn apply_action_result_with_summary_in_slot(
        &mut self,
        slot: ActionSlot,
        label: impl Into<String>,
        summary: Option<String>,
        output: impl Into<String>,
    ) {
        self.last_action_slot = Some(slot);
        self.last_action_label = Some(label.into());
        self.last_action_summary = summary.map(|s| redact_secrets(&s));
        self.last_action_output = Some(redact_secrets(&output.into()));
        self.issue_report_copied = false;
    }

    /// Returns the effective Clash profile path (manual selection or auto-discovered path).
    #[must_use]
    pub fn effective_clash_profile_path(&self) -> Option<&str> {
        let manual = self.clash_profile_path.trim();
        if !manual.is_empty() {
            Some(manual)
        } else {
            self.clash.profile_path.as_deref()
        }
    }

    /// Validates a user-entered domain name for single-domain `adpi-cli diagnose <domain> --json`.
    ///
    /// Uses `adpi_model::DomainName::parse`, rejects leading `-`, IP literals, and single-label hosts.
    pub fn validate_diagnose_domain(raw: &str) -> Result<String, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Введите домен (например, youtube.com)");
        }
        if trimmed.starts_with('-') {
            return Err("Домен не может начинаться с '-'");
        }
        if trimmed.contains(char::is_whitespace) {
            return Err("Домен не должен содержать пробелы");
        }
        if trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
        {
            return Err("Укажите только домен без схемы http://, учётных данных и пути");
        }
        if trimmed.parse::<std::net::IpAddr>().is_ok() {
            return Err("Укажите доменное имя, а не IP-адрес");
        }
        let parsed =
            adpi_model::DomainName::parse(trimmed).map_err(|_| "Некорректный формат домена")?;
        let domain = parsed.as_str();
        if !domain.contains('.') {
            return Err("Некорректный формат домена");
        }
        Ok(domain.to_owned())
    }

    /// Validates a user-entered custom domain name for `adpi-cli domains add/remove`.
    ///
    /// Uses `adpi_model::DomainName::parse`, rejects leading `-`, IP literals (including
    /// trailing-dot IPv4 like `"1.1.1.1."`), URL syntax, and single-label hosts.
    pub fn validate_user_domain(raw: &str) -> Result<String, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Введите домен (например, example.com)");
        }
        if trimmed.starts_with('-') {
            return Err("Домен не может начинаться с '-'");
        }
        if trimmed.contains(char::is_whitespace) {
            return Err("Домен не должен содержать пробелы");
        }
        if trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
        {
            return Err("Укажите только домен без схемы http://, учётных данных и пути");
        }
        let no_trailing_dot = trimmed.trim_end_matches('.');
        if trimmed.parse::<std::net::IpAddr>().is_ok()
            || no_trailing_dot.parse::<std::net::IpAddr>().is_ok()
        {
            return Err("Укажите доменное имя, а не IP-адрес");
        }
        let parsed =
            adpi_model::DomainName::parse(trimmed).map_err(|_| "Некорректный формат домена")?;
        let domain = parsed.as_str();
        if domain.parse::<std::net::IpAddr>().is_ok()
            || domain
                .trim_end_matches('.')
                .parse::<std::net::IpAddr>()
                .is_ok()
        {
            return Err("Укажите доменное имя, а не IP-адрес");
        }
        if !domain.contains('.') {
            return Err("Некорректный формат домена");
        }
        Ok(domain.to_owned())
    }

    /// Recomputes Verdict Board, Ladder, and TrayState from current snapshot and selection.
    pub fn refresh_derived(&mut self) {
        self.verdicts = build_verdict_board(&self.snapshot, &self.selection);
        self.ladder = build_ladder(&self.verdicts);

        let (status, tooltip) = if !self.service_available {
            (
                TrayStatusKind::Offline,
                if self.is_service_not_installed() {
                    "AdaptiveDPI: не установлена".to_owned()
                } else {
                    "AdaptiveDPI: служба не запущена".to_owned()
                },
            )
        } else if self.is_windivert_failed() {
            (
                TrayStatusKind::Offline,
                "AdaptiveDPI: отказ WinDivert".to_owned(),
            )
        } else if self.is_vpn_auto_paused() {
            (
                TrayStatusKind::Paused,
                "AdaptiveDPI: автопауза (обнаружен VPN)".to_owned(),
            )
        } else if self.snapshot.paused {
            (
                TrayStatusKind::Paused,
                "AdaptiveDPI: пауза вручную".to_owned(),
            )
        } else {
            (
                TrayStatusKind::Active,
                "AdaptiveDPI: защита активна".to_owned(),
            )
        };

        self.tray = TrayState {
            status,
            tooltip,
            is_paused: self.snapshot.paused,
            window_visible: self.tray.window_visible,
        };
    }
}
