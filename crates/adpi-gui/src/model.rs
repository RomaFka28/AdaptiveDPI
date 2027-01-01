//! Pure domain models and projection helpers for the AdaptiveDPI desktop GUI.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Compile-time version of the `adpi-gui` binary.
pub const GUI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Primary sidebar navigation tab in the redesigned macOS-style window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NavTab {
    /// Simple user dashboard: big toggle, 4 status cards, quick site check.
    #[default]
    Overview,
    /// Dedicated Clash Verge YAML setup screen.
    ClashVerge,
    /// Strategy calibration screen.
    Calibrate,
    /// Expert telemetry screen (Ladder + Verdict Board + Issue report).
    Expert,
    /// Settings screen (service control, updates, files, uninstall).
    Settings,
}

impl NavTab {
    /// All tabs in sidebar display order.
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::ClashVerge,
        Self::Calibrate,
        Self::Expert,
        Self::Settings,
    ];

    /// Short Russian label shown in the sidebar.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Обзор",
            Self::ClashVerge => "Clash Verge",
            Self::Calibrate => "Подбор",
            Self::Expert => "Для профи",
            Self::Settings => "Настройки",
        }
    }

    /// Maps a sidebar tab to the legacy `GuiMode` enum for report compatibility.
    #[must_use]
    pub const fn to_gui_mode(self) -> GuiMode {
        match self {
            Self::Expert => GuiMode::Expert,
            Self::Overview | Self::ClashVerge | Self::Calibrate | Self::Settings => GuiMode::Simple,
        }
    }
}

/// Logical UI section owning an action feedback banner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionSlot {
    /// Overview tab (service toggle, autostart, quick site check).
    Overview,
    /// Clash Verge setup tab.
    Clash,
    /// Strategy calibration tab.
    Calibrate,
    /// Expert telemetry tab.
    Expert,
    /// Settings tab (service control, updates, files, uninstall).
    Settings,
}

/// Top-level presentation mode for the GUI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuiMode {
    /// Minimal view: one primary control button and four status pills.
    #[default]
    Simple,
    /// Diagnostic view: Verdict Board and strategy Ladder.
    Expert,
}

impl GuiMode {
    /// Returns the toggled mode.
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::Simple => Self::Expert,
            Self::Expert => Self::Simple,
        }
    }

    /// Returns a compact human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Simple => "Simple",
            Self::Expert => "Expert",
        }
    }
}

/// Visual severity of a status pill.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PillStatus {
    /// Healthy / active.
    Healthy,
    /// Degraded, paused, or partial.
    Warning,
    /// Unavailable, stopped, or fatal error.
    Offline,
    /// Not yet reported.
    #[default]
    Unknown,
}

impl PillStatus {
    /// Returns a short text tag suitable for reports and accessibility.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Healthy => "OK",
            Self::Warning => "WARN",
            Self::Offline => "OFF",
            Self::Unknown => "N/A",
        }
    }
}

/// One status pill shown in Simple mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusPill {
    /// Pill title (`Pipeline`, `Voice/Game`, `DNS Pin`, `Clash Verge`).
    pub label: &'static str,
    /// Concise value text.
    pub value: String,
    /// Visual severity.
    pub status: PillStatus,
    /// Additional context shown on hover or in issue reports.
    pub detail: String,
}

/// Parsed snapshot of the `status` IPC response payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceSnapshot {
    /// Reported service version, if present.
    pub version: Option<String>,
    /// Reported service lifecycle state (`running`, `paused`, etc.).
    pub state: Option<String>,
    /// Whether maintenance pause mode is active.
    pub paused: bool,
    /// Origin of the current pause (`"none"`, `"manual"`, `"vpn_auto"`).
    pub pause_origin: Option<String>,
    /// Live WinDivert handle state (`"open_active"`, `"open_paused_direct"`, `"released"`, `"failed_leaked"`, `"not_loaded"`).
    pub driver_handle: Option<String>,
    /// Monotonic service control state transition sequence number.
    pub state_seq: Option<u64>,
    /// Whether `[limits].vpn_auto_pause` is enabled in the active service config.
    pub vpn_auto_pause_enabled: Option<bool>,
    /// Whether the service is currently auto-paused due to a detected full-tunnel VPN.
    pub vpn_auto_paused: bool,
    /// Whether a third-party full-tunnel VPN adapter was detected.
    pub vpn_detected: Option<bool>,
    /// Reported uptime in seconds.
    pub uptime_secs: Option<u64>,
    /// Reported WinDivert state string.
    pub windivert: Option<String>,
    /// Reported pipeline state string.
    pub pipeline: Option<String>,
    /// Fatal error message reported by the service, if any.
    pub fatal: Option<String>,
    /// Number of configured domains.
    pub domains_count: Option<u64>,
    /// Whether automatic strategy switching is enabled.
    pub auto_switch: Option<bool>,
    /// Whether DNS pinning is enabled.
    pub dns_pin_enabled: Option<bool>,
    /// DNS pinning mode string.
    pub dns_pin_mode: Option<String>,
    /// Number of pinned hosts from the last DNS pin pass.
    pub dns_pin_pinned: Option<u64>,
    /// Number of failed hosts from the last DNS pin pass.
    pub dns_pin_failed: Option<u64>,
    /// Optional explicit voice/game status string reported by newer services.
    pub voice_game_state: Option<String>,
    /// Whether `[voice]` is enabled in the service's active `service.toml` config store.
    pub voice_enabled: Option<bool>,
    /// Domain selection summaries embedded in the `status` payload.
    pub embedded_selection: Vec<SelectionEntry>,
    /// Redaction-ready JSON summary fields (kept as structured text).
    pub raw_service_name: Option<String>,
}

/// Checkbox state selecting which service categories to route through AdaptiveDPI in Clash Verge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClashServiceSelection {
    /// Route Discord (chat, voice, media) through AdaptiveDPI.
    pub discord: bool,
    /// Route Roblox (website, API, assets) through AdaptiveDPI.
    pub roblox: bool,
    /// Route X (Twitter) through AdaptiveDPI.
    pub x: bool,
    /// Route GitHub through AdaptiveDPI.
    pub github: bool,
    /// Route other and user-defined domains (`domains.user.toml`, ECH) through AdaptiveDPI.
    pub other: bool,
    /// Route YouTube through AdaptiveDPI (off by default; recommended via Clash proxy).
    pub youtube: bool,
}

impl Default for ClashServiceSelection {
    fn default() -> Self {
        Self {
            discord: true,
            roblox: true,
            x: true,
            github: true,
            other: true,
            youtube: false,
        }
    }
}

impl ClashServiceSelection {
    /// Returns `true` when at least one service group is selected.
    #[must_use]
    pub const fn any_selected(&self) -> bool {
        self.discord || self.roblox || self.x || self.github || self.other || self.youtube
    }

    /// Returns `true` when the selection matches the recommended default (all except YouTube).
    #[must_use]
    pub const fn is_recommended_default(&self) -> bool {
        self.discord && self.roblox && self.x && self.github && self.other && !self.youtube
    }

    /// Formats the selected service groups as a comma-separated CLI `--services` value.
    /// Returns `None` when nothing is selected.
    #[must_use]
    pub fn as_cli_csv(&self) -> Option<String> {
        let mut items = Vec::with_capacity(6);
        if self.discord {
            items.push("discord");
        }
        if self.roblox {
            items.push("roblox");
        }
        if self.x {
            items.push("x");
        }
        if self.github {
            items.push("github");
        }
        if self.other {
            items.push("other");
        }
        if self.youtube {
            items.push("youtube");
        }
        (!items.is_empty()).then(|| items.join(","))
    }

    /// Constructs a selection from canonical service group names reported by `clash status`.
    #[must_use]
    pub fn from_service_names(names: &[String]) -> Self {
        let mut sel = Self {
            discord: false,
            roblox: false,
            x: false,
            github: false,
            other: false,
            youtube: false,
        };
        for name in names {
            match name.trim().to_ascii_lowercase().as_str() {
                "discord" => sel.discord = true,
                "roblox" => sel.roblox = true,
                "x" | "twitter" => sel.x = true,
                "github" => sel.github = true,
                "other" => sel.other = true,
                "youtube" => sel.youtube = true,
                _ => {}
            }
        }
        sel
    }
}

/// Parsed Clash Verge integration snapshot (from `adpi-cli clash status --json`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClashSnapshot {
    /// Whether Clash Verge status has been checked.
    pub checked: bool,
    /// Whether a Clash Verge profile was detected.
    pub detected: bool,
    /// Whether AdaptiveDPI routing rules are currently patched into the profile.
    pub patched: bool,
    /// Resolved profile path reported by `adpi-cli clash status --json`.
    pub profile_path: Option<String>,
    /// Number of managed AdaptiveDPI rules currently present in the profile.
    pub managed_rule_count: u64,
    /// Whether an `.adpi-backup` file exists alongside the profile.
    pub backup_exists: bool,
    /// Whether the managed AdaptiveDPI marker block is malformed/corrupted.
    pub malformed_markers: bool,
    /// Whether the profile contains a top-level `proxy-groups:` section.
    pub has_proxy_groups_section: bool,
    /// Whether the managed `🛡️ AdaptiveDPI` fallback proxy-group is present.
    pub has_adaptive_group: bool,
    /// Auto-detected or active fallback proxy-group name.
    pub fallback_group: Option<String>,
    /// Canonical service group names inferred from the active rules block.
    pub active_services: Vec<String>,
    /// Human-readable status summary.
    pub summary: String,
}

/// One domain row from `domains list-selection` or `status.selection.domains`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionEntry {
    /// Target domain name.
    pub domain: String,
    /// Latched strategy identifier, if any.
    pub active_strategy: Option<String>,
    /// Reason for the last strategy switch, if reported.
    pub last_switch_reason: Option<String>,
    /// Total number of recorded strategy switches.
    pub switches: u64,
    /// Observed server bytes after ClientHello (`None` means not measured).
    pub server_bytes_after_hello: Option<u64>,
    /// Observed client bytes after ClientHello (`None` means not measured).
    pub client_bytes_after_hello: Option<u64>,
    /// Attribution label for traffic counters (`None` if unavailable).
    pub attribution: Option<String>,
    /// Explicit verdict string if reported by the service.
    pub verdict_hint: Option<String>,
    /// Explicit score if reported by the service.
    pub score_hint: Option<i64>,
    /// Whether any strategy is currently quarantined for this domain.
    pub quarantined: bool,
    /// Last reported probe outcome string (e.g. `ok`, `timeout`, `rst`).
    pub last_probe_outcome: Option<String>,
    /// Remaining probe budget in the current window (`B05`).
    pub probe_budget_remaining: Option<u32>,
    /// Shadow projection of a switch that would have been applied (`B05`).
    pub would_switch: Option<WouldSwitchInfo>,
    /// Reason why the selector holds the current strategy (`B05`).
    pub switch_hold_reason: Option<SwitchHoldReasonInfo>,
    /// Remaining switch budget in the rolling window (`B05`).
    pub switch_budget_remaining: Option<u32>,
    /// Remaining minimum dwell time in whole seconds (`B05`).
    pub dwell_remaining_secs: Option<u64>,
    /// Whether fresh-success guard suppresses passive failover (`B05`).
    pub success_guard_active: bool,
    /// Remaining exponential sweep backoff in whole seconds (`B05`).
    pub sweep_backoff_remaining_secs: Option<u64>,
    /// Detailed list of quarantined strategies with remaining cooldown (`B05`).
    pub quarantined_strategies: Vec<QuarantinedStrategyInfo>,
    /// Per-strategy handshake counters (`B05`).
    pub strategies: Vec<StrategyStatInfo>,
}

/// Shadow switch projection (`B05`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WouldSwitchInfo {
    /// Candidate strategy identifier.
    pub candidate: String,
    /// Blocker label (`verdict` or `breaker`).
    pub reason: String,
    /// Evidence label (`tls_failing`, `throttled`, `breaker`, etc.).
    pub evidence: String,
    /// Switch budget remaining when computed.
    pub budget_remaining: u32,
    /// Age of the projection in seconds.
    pub age_seconds: u64,
}

/// Reason why the selector is holding the current strategy (`B05`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwitchHoldReasonInfo {
    /// Machine label of the hold reason.
    pub reason: String,
    /// Optional remaining duration in seconds (e.g. for `dwell_active`).
    pub remaining_secs: Option<u64>,
}

/// One quarantined strategy and its remaining cooldown (`B05`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuarantinedStrategyInfo {
    /// Strategy identifier.
    pub strategy: String,
    /// Remaining cooldown in whole seconds.
    pub remaining_seconds: u64,
}

/// Per-strategy handshake counters (`B05`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrategyStatInfo {
    /// Strategy identifier.
    pub strategy: String,
    /// Total recorded handshake attempts.
    pub attempts: u64,
    /// Total successful handshake attempts.
    pub successes: u64,
    /// Success rate in parts-per-million (`None` before first attempt).
    pub success_ppm: Option<u32>,
    /// EWMA handshake latency in microseconds (`None` before first attempt).
    pub ttfb_micros: Option<u64>,
}

/// Parsed calibration before->after comparison summary (`B04` + `B06`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalibrationComparison {
    /// Schema version reported by `adpi-cli calibrate --json`.
    pub schema_version: Option<u32>,
    /// Targets improved over current configuration.
    pub improved: u64,
    /// Targets kept working without regression.
    pub kept_ok: u64,
    /// Targets that regressed compared to current configuration.
    pub regressed: u64,
    /// Targets that remain failing.
    pub still_failed: u64,
    /// Targets reachable directly without DPI bypass.
    pub direct_ok: u64,
    /// Targets skipped (e.g. inconclusive or missing baseline).
    pub skipped: u64,
    /// Reason why `--apply` is blocked, if any.
    pub apply_blocked_reason: Option<String>,
    /// True when at least one trial hit `stage2.status = "local_read_limit"` (`B06`).
    pub has_local_read_limit: bool,
}

impl CalibrationComparison {
    /// Returns `true` only when applying calibration results is permitted (`B04`).
    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.regressed == 0 && self.apply_blocked_reason.is_none()
    }
}

/// Normalized classification for the Expert Verdict Board.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictKind {
    /// Traffic or selection looks healthy and valid.
    Valid,
    /// Currently probing, switching, or awaiting measurements.
    Testing,
    /// Handshake/transport error observed.
    Error,
    /// Circuit breaker is open due to repeated failures.
    BreakerOpen,
}

impl VerdictKind {
    /// Returns the canonical wire-like tag used in the board and reports.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Testing => "testing",
            Self::Error => "error",
            Self::BreakerOpen => "breaker_open",
        }
    }
}

/// One row on the Expert Verdict Board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerdictEntry {
    /// Domain name.
    pub domain: String,
    /// Active strategy label (`-` when no strategy is latched).
    pub active_strategy: String,
    /// Normalized verdict classification.
    pub kind: VerdictKind,
    /// Last switch reason or fallback label.
    pub last_switch_reason: String,
    /// Recorded switch count.
    pub switches: u64,
    /// Observed server bytes after ClientHello (`None` when unmeasured).
    pub server_bytes_after_hello: Option<u64>,
    /// Observed client bytes after ClientHello (`None` when unmeasured).
    pub client_bytes_after_hello: Option<u64>,
    /// Attribution tag (`unknown` when absent).
    pub attribution: String,
    /// Explicit score hint if supplied by the service.
    pub score_hint: Option<i64>,
    /// Remaining probe budget in the current window (`B05`).
    pub probe_budget_remaining: Option<u32>,
    /// Shadow switch projection (`B05`).
    pub would_switch: Option<WouldSwitchInfo>,
    /// Reason why the selector holds the current strategy (`B05`).
    pub switch_hold_reason: Option<SwitchHoldReasonInfo>,
    /// Remaining switch budget in the rolling window (`B05`).
    pub switch_budget_remaining: Option<u32>,
    /// Remaining dwell time in seconds (`B05`).
    pub dwell_remaining_secs: Option<u64>,
    /// Whether fresh-success guard is active (`B05`).
    pub success_guard_active: bool,
    /// Remaining sweep backoff in seconds (`B05`).
    pub sweep_backoff_remaining_secs: Option<u64>,
    /// Quarantined strategies with remaining cooldowns (`B05`).
    pub quarantined_strategies: Vec<QuarantinedStrategyInfo>,
    /// Per-strategy handshake statistics (`B05`).
    pub strategies: Vec<StrategyStatInfo>,
}

/// One aggregated row in the Expert strategy Ladder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LadderEntry {
    /// Strategy identifier.
    pub strategy: String,
    /// Number of domains currently assigned to this strategy.
    pub domains_count: usize,
    /// Composite score (higher is better).
    pub score: i64,
    /// Aggregated server-side goodput bytes after ClientHello.
    pub goodput_bytes: u64,
    /// Whether at least one domain currently uses this strategy as `valid`.
    pub is_active: bool,
    /// Dominant verdict tag for this strategy.
    pub state_label: &'static str,
}

/// Parses the JSON `data` payload of an IPC `status` response.
#[must_use]
pub fn parse_status_snapshot(value: &Value) -> ServiceSnapshot {
    let str_field =
        |obj: &Value, key: &str| obj.get(key).and_then(Value::as_str).map(ToOwned::to_owned);

    let mut snap = ServiceSnapshot {
        raw_service_name: str_field(value, "service"),
        version: str_field(value, "version"),
        state: str_field(value, "state"),
        paused: value
            .get("paused")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        pause_origin: str_field(value, "pause_origin"),
        driver_handle: str_field(value, "driver_handle"),
        state_seq: value.get("state_seq").and_then(Value::as_u64),
        uptime_secs: value.get("uptime_secs").and_then(Value::as_u64),
        windivert: str_field(value, "windivert"),
        pipeline: str_field(value, "pipeline"),
        fatal: match value.get("fatal") {
            Some(Value::Bool(true)) => Some("Фатальная ошибка pipeline".to_owned()),
            Some(Value::String(s)) if !s.is_empty() => Some(s.to_owned()),
            _ => None,
        },
        domains_count: value.get("domains").and_then(Value::as_u64),
        voice_game_state: str_field(value, "voice_game"),
        voice_enabled: value.get("voice_enabled").and_then(Value::as_bool),
        ..ServiceSnapshot::default()
    };

    if let Some(vpn) = value.get("vpn_auto_pause").filter(|v| v.is_object()) {
        snap.vpn_auto_pause_enabled = vpn.get("enabled").and_then(Value::as_bool);
        snap.vpn_auto_paused = vpn
            .get("auto_paused")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        snap.vpn_detected = vpn.get("vpn_detected").and_then(Value::as_bool);
    }

    if let Some(pin) = value.get("dns_pin").filter(|v| v.is_object()) {
        snap.dns_pin_enabled = pin.get("enabled").and_then(Value::as_bool);
        snap.dns_pin_mode = str_field(pin, "mode");
        if let Some(last) = pin.get("last").filter(|v| v.is_object()) {
            snap.dns_pin_pinned = last.get("pinned").and_then(Value::as_u64);
            snap.dns_pin_failed = last.get("failed").and_then(Value::as_u64);
        }
    }

    if let Some(selection) = value.get("selection").filter(|v| v.is_object()) {
        snap.auto_switch = selection.get("auto_switch").and_then(Value::as_bool);
        if let Some(domains) = selection.get("domains").and_then(Value::as_array) {
            snap.embedded_selection = domains.iter().map(parse_selection_item).collect();
        }
    }

    snap
}

/// Parses the JSON `data` payload of an IPC `domains list-selection` response.
#[must_use]
pub fn parse_selection_entries(value: &Value) -> Vec<SelectionEntry> {
    if let Some(entries) = value.get("entries").and_then(Value::as_array) {
        return entries.iter().map(parse_selection_item).collect();
    }
    if let Some(domains) = value.get("domains").and_then(Value::as_array) {
        return domains.iter().map(parse_selection_item).collect();
    }
    Vec::new()
}

/// Parses the JSON output of `adpi-cli clash status --json`.
#[must_use]
pub fn parse_clash_status(value: &Value) -> ClashSnapshot {
    let patched = value
        .get("patched")
        .and_then(Value::as_bool)
        .or_else(|| value.get("rules_present").and_then(Value::as_bool))
        .unwrap_or(false);
    let detected = value
        .get("detected")
        .and_then(Value::as_bool)
        .or_else(|| value.get("profile_found").and_then(Value::as_bool))
        .or_else(|| {
            value
                .get("profile")
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(patched);
    let has_proxy_groups_section = value
        .get("has_proxy_groups_section")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_adaptive_group = value
        .get("has_adaptive_group")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let summary = value
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| value.get("state").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if patched {
                if has_adaptive_group {
                    "AdaptiveDPI fallback active".to_owned()
                } else {
                    "DIRECT rules active".to_owned()
                }
            } else if detected {
                "profile found (unpatched)".to_owned()
            } else {
                "not detected".to_owned()
            }
        });

    let profile_path = value
        .get("profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let managed_rule_count = value
        .get("managed_rule_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let backup_exists = value
        .get("backup_exists")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let malformed_markers = value
        .get("malformed_markers")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fallback_group = value
        .get("fallback_group")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let active_services = value
        .get("active_services")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    ClashSnapshot {
        checked: true,
        detected,
        patched,
        profile_path,
        managed_rule_count,
        backup_exists,
        malformed_markers,
        has_proxy_groups_section,
        has_adaptive_group,
        fallback_group,
        active_services,
        summary,
    }
}

fn parse_selection_item(item: &Value) -> SelectionEntry {
    let domain = item
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let active_strategy = item
        .get("active_strategy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let last_switch_reason = item
        .get("last_switch_reason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let switches = item.get("switches").and_then(Value::as_u64).unwrap_or(0);
    let verdict_hint = item
        .get("verdict")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let score_hint = item.get("score").and_then(Value::as_i64);
    let quarantined_strategies = match item.get("quarantined") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|entry| {
                let strategy = entry.get("strategy")?.as_str()?.to_owned();
                let remaining_seconds = entry
                    .get("remaining_seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                Some(QuarantinedStrategyInfo {
                    strategy,
                    remaining_seconds,
                })
            })
            .collect(),
        _ => Vec::new(),
    };
    let quarantined = match item.get("quarantined") {
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Bool(flag)) => *flag,
        _ => false,
    };
    let last_probe_outcome = item
        .get("last_probe_outcome")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let probe_budget_remaining = item
        .get("probe_budget_remaining")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let would_switch = item
        .get("would_switch")
        .filter(|v| v.is_object())
        .and_then(|ws| {
            let candidate = ws.get("candidate")?.as_str()?.to_owned();
            let reason = ws
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let evidence = ws
                .get("evidence")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let budget_remaining = ws
                .get("budget_remaining")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let age_seconds = ws.get("age_seconds").and_then(Value::as_u64).unwrap_or(0);
            Some(WouldSwitchInfo {
                candidate,
                reason,
                evidence,
                budget_remaining,
                age_seconds,
            })
        });
    let switch_hold_reason = item
        .get("switch_hold_reason")
        .filter(|v| v.is_object())
        .and_then(|hold| {
            let reason = hold.get("reason")?.as_str()?.to_owned();
            let remaining_secs = hold.get("remaining_secs").and_then(Value::as_u64);
            Some(SwitchHoldReasonInfo {
                reason,
                remaining_secs,
            })
        });
    let switch_budget_remaining = item
        .get("switch_budget_remaining")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let dwell_remaining_secs = item.get("dwell_remaining_secs").and_then(Value::as_u64);
    let success_guard_active = item
        .get("success_guard_active")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sweep_backoff_remaining_secs = item
        .get("sweep_backoff_remaining_secs")
        .and_then(Value::as_u64);
    let strategies = item
        .get("strategies")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let strategy = s.get("strategy")?.as_str()?.to_owned();
                    let attempts = s.get("attempts").and_then(Value::as_u64).unwrap_or(0);
                    let successes = s.get("successes").and_then(Value::as_u64).unwrap_or(0);
                    let success_ppm = s
                        .get("success_ppm")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok());
                    let ttfb_micros = s.get("ttfb_micros").and_then(Value::as_u64);
                    Some(StrategyStatInfo {
                        strategy,
                        attempts,
                        successes,
                        success_ppm,
                        ttfb_micros,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let (server_bytes_after_hello, client_bytes_after_hello, attribution) =
        match item.get("traffic").filter(|v| v.is_object()) {
            Some(traffic) => (
                traffic
                    .get("server_bytes_after_hello")
                    .and_then(Value::as_u64),
                traffic
                    .get("client_bytes_after_hello")
                    .and_then(Value::as_u64),
                traffic
                    .get("attribution")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            ),
            None => (None, None, None),
        };

    SelectionEntry {
        domain,
        active_strategy,
        last_switch_reason,
        switches,
        server_bytes_after_hello,
        client_bytes_after_hello,
        attribution,
        verdict_hint,
        score_hint,
        quarantined,
        last_probe_outcome,
        probe_budget_remaining,
        would_switch,
        switch_hold_reason,
        switch_budget_remaining,
        dwell_remaining_secs,
        success_guard_active,
        sweep_backoff_remaining_secs,
        quarantined_strategies,
        strategies,
    }
}

/// Builds the four Simple-mode status pills (`Pipeline`, `Voice/Game`, `DNS Pin`, `Clash Verge`).
#[must_use]
pub fn build_pills(
    snapshot: &ServiceSnapshot,
    clash: &ClashSnapshot,
    service_available: bool,
) -> [StatusPill; 4] {
    let pipeline_pill = if !service_available {
        StatusPill {
            label: "Pipeline",
            value: "Offline".to_owned(),
            status: PillStatus::Offline,
            detail: "Service IPC endpoint is unavailable".to_owned(),
        }
    } else if let Some(fatal) = &snapshot.fatal {
        StatusPill {
            label: "Pipeline",
            value: "Fault".to_owned(),
            status: PillStatus::Offline,
            detail: fatal.clone(),
        }
    } else if snapshot.paused {
        StatusPill {
            label: "Pipeline",
            value: "Paused".to_owned(),
            status: PillStatus::Warning,
            detail: "Maintenance direct mode is active".to_owned(),
        }
    } else {
        let state = snapshot
            .pipeline
            .as_deref()
            .or(snapshot.state.as_deref())
            .unwrap_or("unknown");
        let status = match state {
            "attached" | "active" | "running" | "ready" | "ok" => PillStatus::Healthy,
            "not_attached" | "detached" | "control_only" | "closing" | "paused" | "degraded"
            | "starting" => PillStatus::Warning,
            "stopped" | "error" | "failed" | "fault" => PillStatus::Offline,
            _ => PillStatus::Unknown,
        };
        StatusPill {
            label: "Pipeline",
            value: state.to_owned(),
            status,
            detail: snapshot
                .windivert
                .as_deref()
                .map_or_else(String::new, |wd| format!("WinDivert: {wd}")),
        }
    };

    let voice_game_pill = if !service_available {
        StatusPill {
            label: "Voice/Game",
            value: "Offline".to_owned(),
            status: PillStatus::Offline,
            detail: "Service unavailable".to_owned(),
        }
    } else if let Some(explicit) = &snapshot.voice_game_state {
        let status = match explicit.as_str() {
            "ok" | "active" | "healthy" | "passthrough" => PillStatus::Healthy,
            "paused" | "degraded" => PillStatus::Warning,
            "error" | "failed" => PillStatus::Offline,
            _ => PillStatus::Unknown,
        };
        StatusPill {
            label: "Voice/Game",
            value: explicit.clone(),
            status,
            detail: "Reported by service status".to_owned(),
        }
    } else if snapshot.paused {
        StatusPill {
            label: "Voice/Game",
            value: "Direct".to_owned(),
            status: PillStatus::Warning,
            detail: "Service paused (direct passthrough)".to_owned(),
        }
    } else if snapshot.fatal.is_some() {
        StatusPill {
            label: "Voice/Game",
            value: "Degraded".to_owned(),
            status: PillStatus::Offline,
            detail: "Pipeline reported a fatal error".to_owned(),
        }
    } else {
        StatusPill {
            label: "Voice/Game",
            value: "Ready".to_owned(),
            status: PillStatus::Healthy,
            detail: "UDP/voice telemetry not reported separately; service is healthy".to_owned(),
        }
    };

    let dns_pin_pill = if !service_available {
        StatusPill {
            label: "DNS Pin",
            value: "Offline".to_owned(),
            status: PillStatus::Offline,
            detail: "Service unavailable".to_owned(),
        }
    } else {
        match snapshot.dns_pin_enabled {
            Some(true) => {
                let failed = snapshot.dns_pin_failed.unwrap_or(0);
                let pinned = snapshot.dns_pin_pinned.unwrap_or(0);
                let mode = snapshot.dns_pin_mode.as_deref().unwrap_or("active");
                let status = if failed > 0 {
                    PillStatus::Warning
                } else {
                    PillStatus::Healthy
                };
                StatusPill {
                    label: "DNS Pin",
                    value: format!("{mode} ({pinned})"),
                    status,
                    detail: format!("pinned={pinned}, failed={failed}"),
                }
            }
            Some(false) => StatusPill {
                label: "DNS Pin",
                value: "Off".to_owned(),
                status: PillStatus::Unknown,
                detail: "DNS pinning is disabled".to_owned(),
            },
            None => StatusPill {
                label: "DNS Pin",
                value: "N/A".to_owned(),
                status: PillStatus::Unknown,
                detail: "Service did not report dns_pin status".to_owned(),
            },
        }
    };

    let clash_pill = if !clash.checked {
        StatusPill {
            label: "Clash Verge",
            value: "Unchecked".to_owned(),
            status: PillStatus::Unknown,
            detail: "Run Clash status or setup action".to_owned(),
        }
    } else if clash.patched {
        StatusPill {
            label: "Clash Verge",
            value: "Patched".to_owned(),
            status: PillStatus::Healthy,
            detail: clash.summary.clone(),
        }
    } else if clash.detected {
        StatusPill {
            label: "Clash Verge",
            value: "Needs patch".to_owned(),
            status: PillStatus::Warning,
            detail: clash.summary.clone(),
        }
    } else {
        StatusPill {
            label: "Clash Verge",
            value: "Not found".to_owned(),
            status: PillStatus::Unknown,
            detail: clash.summary.clone(),
        }
    };

    [pipeline_pill, voice_game_pill, dns_pin_pill, clash_pill]
}

/// Classifies one domain selection entry into a Verdict Board state.
#[must_use]
pub fn classify_verdict(entry: &SelectionEntry) -> VerdictKind {
    if let Some(hint) = entry.verdict_hint.as_deref() {
        let lower = hint.to_ascii_lowercase();
        if lower.contains("breaker") || lower.contains("open") {
            return VerdictKind::BreakerOpen;
        }
        if lower.contains("err") || lower.contains("fail") || lower.contains("fault") {
            return VerdictKind::Error;
        }
        if lower.contains("test") || lower.contains("prob") || lower.contains("pend") {
            return VerdictKind::Testing;
        }
        if lower.contains("valid") || lower.contains("ok") || lower.contains("health") {
            return VerdictKind::Valid;
        }
    }

    if let Some(probe) = entry.last_probe_outcome.as_deref() {
        let lower = probe.to_ascii_lowercase();
        if lower.contains("err")
            || lower.contains("fail")
            || lower.contains("timeout")
            || lower.contains("rst")
            || lower.contains("block")
        {
            return VerdictKind::Error;
        }
        if lower.contains("ok") || lower.contains("success") || lower.contains("health") {
            return VerdictKind::Valid;
        }
    }

    if entry.quarantined {
        return VerdictKind::BreakerOpen;
    }

    let reason_lower = entry
        .last_switch_reason
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if reason_lower.contains("recovery") || reason_lower.contains("recovered") {
        return VerdictKind::Valid;
    }
    if reason_lower == "breaker_open"
        || reason_lower == "breaker_failover"
        || reason_lower.contains("cooldown")
    {
        return VerdictKind::BreakerOpen;
    }
    if reason_lower.contains("error")
        || reason_lower.contains("fail")
        || reason_lower.contains("rst")
        || reason_lower.contains("timeout")
        || reason_lower.contains("block")
    {
        return VerdictKind::Error;
    }
    if reason_lower.contains("test")
        || reason_lower.contains("probe")
        || reason_lower.contains("calibrat")
        || entry.active_strategy.is_none()
    {
        return VerdictKind::Testing;
    }

    if let Some(server_bytes) = entry.server_bytes_after_hello {
        if server_bytes > 0 {
            return VerdictKind::Valid;
        }
        return VerdictKind::Testing;
    }

    VerdictKind::Valid
}

fn selection_entry_info_score(entry: &SelectionEntry) -> u8 {
    let mut score = 0u8;
    if entry.active_strategy.is_some() {
        score += 4;
    }
    if entry.server_bytes_after_hello.is_some_and(|b| b > 0) {
        score += 4;
    } else if entry.server_bytes_after_hello.is_some() {
        score += 1;
    }
    if entry.switches > 0 {
        score += 2;
    }
    if entry
        .last_probe_outcome
        .as_deref()
        .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
    {
        score += 2;
    }
    if entry.quarantined {
        score += 1;
    }
    score
}

/// Builds the Expert Verdict Board by merging explicit selection entries with embedded status entries.
#[must_use]
pub fn build_verdict_board(
    snapshot: &ServiceSnapshot,
    selection: &[SelectionEntry],
) -> Vec<VerdictEntry> {
    let mut merged: BTreeMap<String, &SelectionEntry> = BTreeMap::new();
    for entry in selection.iter().chain(snapshot.embedded_selection.iter()) {
        match merged.get(&entry.domain) {
            Some(existing)
                if selection_entry_info_score(existing) >= selection_entry_info_score(entry) => {}
            _ => {
                merged.insert(entry.domain.clone(), entry);
            }
        }
    }

    merged
        .into_values()
        .map(|entry| VerdictEntry {
            domain: entry.domain.clone(),
            active_strategy: entry
                .active_strategy
                .clone()
                .unwrap_or_else(|| "-".to_owned()),
            kind: classify_verdict(entry),
            last_switch_reason: entry
                .last_switch_reason
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
            switches: entry.switches,
            server_bytes_after_hello: entry.server_bytes_after_hello,
            client_bytes_after_hello: entry.client_bytes_after_hello,
            attribution: entry
                .attribution
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
            score_hint: entry.score_hint,
            probe_budget_remaining: entry.probe_budget_remaining,
            would_switch: entry.would_switch.clone(),
            switch_hold_reason: entry.switch_hold_reason.clone(),
            switch_budget_remaining: entry.switch_budget_remaining,
            dwell_remaining_secs: entry.dwell_remaining_secs,
            success_guard_active: entry.success_guard_active,
            sweep_backoff_remaining_secs: entry.sweep_backoff_remaining_secs,
            quarantined_strategies: entry.quarantined_strategies.clone(),
            strategies: entry.strategies.clone(),
        })
        .collect()
}

/// Aggregates Verdict Board rows into a sorted strategy Ladder (highest score and goodput first).
#[must_use]
pub fn build_ladder(verdicts: &[VerdictEntry]) -> Vec<LadderEntry> {
    struct Acc {
        domains_count: usize,
        score_sum: i64,
        goodput_bytes: u64,
        has_valid: bool,
        has_testing: bool,
        has_error: bool,
        has_breaker: bool,
    }

    let mut map: BTreeMap<String, Acc> = BTreeMap::new();

    for row in verdicts {
        if row.active_strategy == "-" {
            continue;
        }
        let acc = map.entry(row.active_strategy.clone()).or_insert(Acc {
            domains_count: 0,
            score_sum: 0,
            goodput_bytes: 0,
            has_valid: false,
            has_testing: false,
            has_error: false,
            has_breaker: false,
        });
        acc.domains_count += 1;
        let base_score = row.score_hint.unwrap_or(match row.kind {
            VerdictKind::Valid => 100,
            VerdictKind::Testing => 50,
            VerdictKind::Error => 10,
            VerdictKind::BreakerOpen => -50,
        });
        acc.score_sum = acc.score_sum.saturating_add(base_score);
        acc.goodput_bytes = acc
            .goodput_bytes
            .saturating_add(row.server_bytes_after_hello.unwrap_or(0));
        match row.kind {
            VerdictKind::Valid => acc.has_valid = true,
            VerdictKind::Testing => acc.has_testing = true,
            VerdictKind::Error => acc.has_error = true,
            VerdictKind::BreakerOpen => acc.has_breaker = true,
        }
    }

    let mut ladder: Vec<LadderEntry> = map
        .into_iter()
        .map(|(strategy, acc)| {
            let count = i64::try_from(acc.domains_count.max(1)).unwrap_or(1);
            let avg_score = acc.score_sum / count;
            let state_label = if acc.has_breaker {
                VerdictKind::BreakerOpen.tag()
            } else if acc.has_error {
                VerdictKind::Error.tag()
            } else if acc.has_valid {
                VerdictKind::Valid.tag()
            } else {
                VerdictKind::Testing.tag()
            };
            LadderEntry {
                strategy,
                domains_count: acc.domains_count,
                score: avg_score,
                goodput_bytes: acc.goodput_bytes,
                is_active: acc.has_valid,
                state_label,
            }
        })
        .collect();

    ladder.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.goodput_bytes.cmp(&a.goodput_bytes))
            .then_with(|| a.strategy.cmp(&b.strategy))
    });

    ladder
}

/// Discovers local Clash Verge `.yaml` profile files in standard user directories.
/// Excludes index/helper files (`profiles.yaml`, `Merge.yaml`, `Script.yaml`) and skips symlinks.
#[must_use]
pub fn discover_clash_profiles() -> Vec<String> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let base = std::path::PathBuf::from(appdata);
        dirs.push(
            base.join("io.github.clash-verge-rev.clash-verge-rev")
                .join("profiles"),
        );
        dirs.push(base.join("clash-verge").join("profiles"));
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        dirs.push(
            std::path::PathBuf::from(home)
                .join(".config")
                .join("clash-verge")
                .join("profiles"),
        );
    }
    discover_clash_profiles_in(&dirs)
}

/// Scans the given directories for candidate Clash Verge profile files (testable helper).
#[must_use]
pub fn discover_clash_profiles_in(dirs: &[std::path::PathBuf]) -> Vec<String> {
    let mut found = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = file_name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "profiles.yaml"
                    | "profiles.yml"
                    | "merge.yaml"
                    | "merge.yml"
                    | "script.yaml"
                    | "script.yml"
            ) {
                continue;
            }
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
            if !is_yaml {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_file() {
                found.push(path.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Formats `adpi-cli diagnose --suite --json` or `adpi-cli diagnose <domain> --json`
/// into a readable Russian summary for users.
#[must_use]
pub fn format_diagnose_summary(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;

    let format_entry = |entry: &Value| -> (String, bool) {
        let domain = entry.get("domain").and_then(Value::as_str).unwrap_or("?");
        let verdict = entry.get("verdict").and_then(Value::as_str).unwrap_or("?");
        let strategy = entry
            .get("strategy")
            .and_then(Value::as_str)
            .map(|s| format!(" [{s}]"))
            .unwrap_or_default();
        let tcp_ms = entry
            .get("tcp")
            .and_then(|t| t.get("latency_ms"))
            .and_then(Value::as_u64);
        let tls_ms = entry
            .get("tls")
            .and_then(|t| t.get("latency_ms"))
            .and_then(Value::as_u64);
        let latency = match (tcp_ms, tls_ms) {
            (Some(tcp), Some(tls)) => format!(" (TCP {tcp} ms, TLS {tls} ms)"),
            (Some(tcp), None) => format!(" (TCP {tcp} ms)"),
            (None, Some(tls)) => format!(" (TLS {tls} ms)"),
            (None, None) => String::new(),
        };
        let status_label = diagnose_verdict_label_ru(verdict);
        let tls_http_status = entry
            .get("tls")
            .and_then(|t| t.get("http_status"))
            .and_then(Value::as_u64);
        let tls_error_kind = entry
            .get("tls")
            .and_then(|t| t.get("error_kind"))
            .and_then(Value::as_str);
        let tls_detail = match (tls_http_status, tls_error_kind) {
            (Some(code), _) => format!(" [HTTP {code}]"),
            (None, Some(kind)) => format!(" [{}]", diagnose_tls_error_label_ru(kind)),
            (None, None) => String::new(),
        };
        let has_ipv6_leak = entry
            .get("ipv6_bypass_leak")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let leak_note = if has_ipv6_leak {
            " [!] Утечка IPv6"
        } else {
            ""
        };
        (
            format!("• {domain} — {status_label}{tls_detail}{strategy}{latency}{leak_note}"),
            has_ipv6_leak,
        )
    };

    // Single-domain `diagnose <domain> --json` output.
    let Some(entries) = value.get("entries").and_then(Value::as_array) else {
        if value.get("domain").is_some() && value.get("verdict").is_some() {
            let (line, has_leak) = format_entry(&value);
            let mut lines = vec![line];
            if has_leak {
                lines.push(
                    "Внимание: обнаружена утечка IPv6 (домен в allowlist, filter.ipv6=false, есть глобальный AAAA)."
                        .to_owned(),
                );
            }
            return Some(lines.join("\n"));
        }
        return None;
    };

    let mut lines = Vec::new();
    if let Some(summary) = value.get("summary") {
        let headline = summary
            .get("headline")
            .and_then(Value::as_str)
            .unwrap_or("Проверка завершена");
        let ok = summary.get("ok").and_then(Value::as_u64).unwrap_or(0);
        let total = summary
            .get("total")
            .and_then(Value::as_u64)
            .unwrap_or(entries.len() as u64);
        let likely_blocked = summary
            .get("likely_blocked")
            .or_else(|| summary.get("blocked"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let failed = summary.get("failed").and_then(Value::as_u64);
        if let Some(failed_count) = failed {
            lines.push(format!(
                "Итог: {headline} ({ok}/{total} OK, сбоев: {failed_count}, вероятных блокировок: {likely_blocked})"
            ));
        } else {
            lines.push(format!(
                "Итог: {headline} ({ok}/{total} OK, заблокировано: {likely_blocked})"
            ));
        }
    }

    let mut any_ipv6_leak = false;
    for entry in entries {
        let (line, has_leak) = format_entry(entry);
        any_ipv6_leak |= has_leak;
        lines.push(line);
    }

    if any_ipv6_leak {
        lines.push(
            "Внимание: обнаружена утечка IPv6 у одного или нескольких доменов (filter.ipv6=false, локальный DNS вернул глобальный AAAA)."
                .to_owned(),
        );
    }

    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn diagnose_verdict_label_ru(verdict: &str) -> &str {
    match verdict {
        "ok" => "OK",
        "dns_blocked" => "БЛОКИРОВКА DNS",
        "tls_failed" => "СБОЙ TLS/SNI",
        "sni_blocked" => "БЛОКИРОВКА SNI",
        "ip_blocked" => "БЛОКИРОВКА IP",
        "tcp_refused" => "TCP ОТКЛОНЁН (443)",
        "tcp_timeout" => "ТАЙМАУТ TCP (443)",
        "tcp_reset" => "СБРОС TCP (443)",
        "tcp_unreachable" => "TCP НЕДОСТУПЕН (443)",
        "nxdomain" => "ДОМЕН НЕ НАЙДЕН",
        "blocked" => "БЛОКИРОВКА",
        "inconclusive" => "НЕОПРЕДЕЛЕНО",
        other => other,
    }
}

fn diagnose_tls_error_label_ru(error_kind: &str) -> &str {
    match error_kind {
        "timeout" => "таймаут",
        "cert_error" => "ошибка сертификата",
        "reset" => "сброс соединения",
        "connect_error" => "ошибка соединения",
        "dns_error" => "ошибка DNS",
        "winhttp_error" => "ошибка TLS/WinHTTP",
        other => other,
    }
}

/// Parses `comparison` (`B04`) and `local_read_limit` (`B06`) from `adpi-cli calibrate --json`.
#[must_use]
pub fn parse_calibrate_comparison(raw: &str) -> Option<CalibrationComparison> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;
    let schema_version = value
        .get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let has_local_read_limit =
        value
            .get("targets")
            .and_then(Value::as_array)
            .is_some_and(|targets| {
                targets.iter().any(|target| {
                    target
                        .get("trials")
                        .and_then(Value::as_array)
                        .is_some_and(|trials| {
                            trials.iter().any(|trial| {
                                trial
                                    .get("stage2")
                                    .and_then(|s| s.get("status"))
                                    .and_then(Value::as_str)
                                    == Some("local_read_limit")
                            })
                        })
                })
            });

    let comp = value.get("comparison").filter(|v| v.is_object())?;
    let get_u64 = |key: &str| comp.get(key).and_then(Value::as_u64).unwrap_or(0);
    let apply_blocked_reason = comp
        .get("apply_blocked_reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Some(CalibrationComparison {
        schema_version,
        improved: get_u64("improved"),
        kept_ok: get_u64("kept_ok"),
        regressed: get_u64("regressed"),
        still_failed: get_u64("still_failed"),
        direct_ok: get_u64("direct_ok"),
        skipped: get_u64("skipped"),
        apply_blocked_reason,
        has_local_read_limit,
    })
}

/// Formats a human-readable Russian label for a `SwitchHoldReason` (`B05`).
#[must_use]
pub fn switch_hold_reason_label_ru(reason: &str) -> &str {
    match reason {
        "shadow_disabled" => "автоподбор отключён",
        "ip_blocked" => "IP заблокирован общим вердиктом",
        "current_healthy" => "текущая стратегия исправна",
        "passive_episode_spent" => "пассивная смена в эпизоде уже использована",
        "all_alternatives_blocked" => "все альтернативы заблокированы или в карантине",
        "dwell_active" => "идёт минимальная выдержка (dwell)",
        "switch_budget_exhausted" => "бюджет переключений исчерпан",
        other => other,
    }
}

/// Formats `adpi-cli calibrate --service all --json` into a readable Russian summary for users.
#[must_use]
pub fn format_calibrate_summary(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;
    let targets = value.get("targets")?.as_array()?;

    let mut lines = Vec::new();
    if let Some(tally) = value.get("tally").and_then(Value::as_str) {
        if !tally.trim().is_empty() {
            lines.push(format!("Сводка: {tally}"));
        }
    }
    if let Some(comp) = parse_calibrate_comparison(raw) {
        lines.push(format!(
            "Было -> стало: улучшено={}, без изменений={}, регрессии={}, сбой={}, напрямую OK={}, пропущено={}",
            comp.improved, comp.kept_ok, comp.regressed, comp.still_failed, comp.direct_ok, comp.skipped
        ));
        if comp.has_local_read_limit {
            lines.push(
                "Примечание Stage 2: достигнут локальный лимит чтения (local_read_limit)."
                    .to_owned(),
            );
        }
        if let Some(reason) = comp.apply_blocked_reason {
            lines.push(format!("Применение заблокировано: {reason}"));
        }
    }
    if let Some(apply) = value.get("apply") {
        let saved = apply.get("saved").and_then(Value::as_bool).unwrap_or(false);
        let mode_note = if saved {
            "изменения сохранены"
        } else {
            "пробный прогон (без записи в domains.toml)"
        };
        lines.push(format!("Режим: {mode_note}"));
    }

    for target in targets {
        let service = target
            .get("service")
            .and_then(Value::as_str)
            .or_else(|| target.get("domain").and_then(Value::as_str))
            .unwrap_or("?");
        let winner = target.get("winner").and_then(Value::as_str);
        let median = target.get("winner_median_ms").and_then(Value::as_u64);
        let completeness = target
            .get("completeness")
            .and_then(Value::as_str)
            .unwrap_or("");
        let result = match (winner, median) {
            (Some(w), Some(ms)) => format!("кандидат `{w}` ({ms} ms)"),
            (Some(w), None) => format!("кандидат `{w}`"),
            (None, _) => {
                if completeness.is_empty() {
                    "изменений не требуется / нет победителя".to_owned()
                } else {
                    format!("нет победителя ({completeness})")
                }
            }
        };
        lines.push(format!("• {service}: {result}"));
    }

    Some(lines.join("\n"))
}

/// Returns the first existing Clash Verge `profiles/` directory for the file picker dialog.
#[must_use]
pub fn default_clash_profiles_dir() -> Option<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let base = std::path::PathBuf::from(appdata);
        dirs.push(
            base.join("io.github.clash-verge-rev.clash-verge-rev")
                .join("profiles"),
        );
        dirs.push(base.join("io.github.clash-verge-rev.clash-verge-rev"));
        dirs.push(base.join("clash-verge").join("profiles"));
    }
    dirs.into_iter().find(|d| d.is_dir())
}

/// Parses the JSON output of `adpi-cli autostart status --json`.
#[must_use]
pub fn parse_autostart_status(value: &Value) -> (Option<bool>, Option<String>) {
    let enabled = value.get("enabled").and_then(Value::as_bool);
    let start_mode = value
        .get("start_mode")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (enabled, start_mode)
}

/// Snapshot of the last `adpi-cli update --check --json` result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateCheckSnapshot {
    /// True once an update check succeeded.
    pub checked: bool,
    /// Latest available release version reported by the checker.
    pub available_version: Option<String>,
    /// Installed service version reported by the checker, if present.
    pub installed_version: Option<String>,
    /// True when the installed version is already up to date.
    pub up_to_date: bool,
    /// Short Russian user-facing summary of the check result.
    pub summary: String,
}

impl UpdateCheckSnapshot {
    /// Returns the newer available version if an update is available relative to `gui_version` or `service_version`.
    #[must_use]
    pub fn available_update_version(
        &self,
        gui_version: &str,
        service_version: Option<&str>,
    ) -> Option<&str> {
        if !self.checked {
            return None;
        }
        let available = self
            .available_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())?;
        let service_version = service_version.map(str::trim).filter(|v| !v.is_empty());
        if is_version_newer(available, gui_version)
            || service_version.is_some_and(|svc| is_version_newer(available, svc))
            || (service_version.is_none() && !self.up_to_date)
        {
            return Some(available);
        }
        None
    }
}

/// Returns `true` when `candidate` is a valid semver triple strictly newer than `current`.
pub fn is_version_newer(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let stripped = s.trim().trim_start_matches(['v', 'V']);
        let mut parts = stripped.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((major, minor, patch))
    };
    match (parse(candidate), parse(current)) {
        (Some(cand), Some(curr)) => cand > curr,
        _ => false,
    }
}

/// Parsed outcome of `adpi-cli update --setup --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupUpdateResult {
    /// A newer installer was verified and saved to `setup_path`.
    Downloaded {
        /// Version of the downloaded installer.
        version: String,
        /// Path to the downloaded installer executable.
        setup_path: String,
    },
    /// Current installation is already up to date.
    UpToDate {
        /// Latest version reported by the CLI.
        version: String,
    },
}

/// Parses `adpi-cli update --setup --json` output into a typed [`SetupUpdateResult`].
#[must_use]
pub fn parse_setup_update_result(raw: &str) -> Option<SetupUpdateResult> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;
    let status = value.get("status").and_then(Value::as_str)?;
    let version = value
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    match status {
        "downloaded" => {
            let setup_path = value
                .get("setup_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            Some(SetupUpdateResult::Downloaded {
                version,
                setup_path,
            })
        }
        "up_to_date" => Some(SetupUpdateResult::UpToDate { version }),
        _ => None,
    }
}

/// Parses `adpi-cli update --check --json` output into an `UpdateCheckSnapshot`.
#[must_use]
pub fn parse_update_check(raw: &str) -> Option<UpdateCheckSnapshot> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;
    let available = value
        .get("available")
        .or_else(|| value.get("available_version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let update = value.get("update");
    let status = update
        .and_then(|u| u.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let installed = update
        .and_then(|u| u.get("installed_version"))
        .or_else(|| value.get("installed_version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let up_to_date = value
        .get("up_to_date")
        .and_then(Value::as_bool)
        .unwrap_or(status == "up_to_date");

    let summary = if up_to_date {
        match (&installed, &available) {
            (Some(ver), _) => format!("Установлена актуальная версия v{ver}."),
            (None, Some(ver)) => format!("Установлена актуальная версия v{ver}."),
            (None, None) => "Установлена актуальная версия.".to_owned(),
        }
    } else if let Some(ver) = &available {
        format!(
            "Доступно обновление v{ver}. Можно обновить службу кнопкой ниже или скачать AdaptiveDPI-Setup.exe."
        )
    } else {
        "Проверка обновлений завершена.".to_owned()
    };

    Some(UpdateCheckSnapshot {
        checked: true,
        available_version: available,
        installed_version: installed,
        up_to_date,
        summary,
    })
}

/// Formats `adpi-cli update --json` output into a clear Russian summary.
#[must_use]
pub fn format_update_apply_summary(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("OK") {
        return Some(
            "Обновление службы выполнено. Если в релизе обновлялся интерфейс (GUI) или драйвер WinDivert — скачайте новый AdaptiveDPI-Setup.exe."
                .to_owned(),
        );
    }
    let value: Value = serde_json::from_str(trimmed).ok()?;
    if value.get("status").and_then(Value::as_str) == Some("ok")
        && value.get("elevated").and_then(Value::as_bool) == Some(true)
    {
        return Some(
            "Обновление службы выполнено. Если в релизе обновлялся интерфейс (GUI) или драйвер WinDivert — скачайте новый AdaptiveDPI-Setup.exe."
                .to_owned(),
        );
    }
    let update = value.get("update")?;
    let status = update.get("status").and_then(Value::as_str)?;
    let installed = update.get("installed_version").and_then(Value::as_str);
    let previous = update.get("previous_version").and_then(Value::as_str);
    let text = match status {
        "up_to_date" => match installed {
            Some(ver) => format!("Служба уже обновлена до актуальной версии v{ver}."),
            None => "Уже установлена актуальная версия.".to_owned(),
        },
        "installed" => format!(
            "Служба обновлена: v{} → v{}. Если в релизе обновлялся интерфейс или WinDivert, запустите новый AdaptiveDPI-Setup.exe.",
            previous.unwrap_or("?"),
            installed.unwrap_or("?"),
        ),
        "rolled_back" => match installed {
            Some(ver) => format!("Обновление не удалось, выполнен откат на v{ver}."),
            None => "Обновление не удалось и было безопасно отменено (выполнен откат).".to_owned(),
        },
        "rollback_failed" => match installed {
            Some(ver) => format!(
                "Обновление и откат завершились с ошибкой. Проверьте установку (v{ver})."
            ),
            None => "Ошибка обновления и неполный откат — проверьте состояние службы или переустановите AdaptiveDPI-Setup.exe.".to_owned(),
        },
        _ => return None,
    };
    Some(text)
}

/// Formats structured CLI JSON errors (`{"code":...,"message":...,"status":"error"}`) for users.
#[must_use]
pub fn format_cli_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        let code = value.get("code").and_then(Value::as_str).unwrap_or("");
        let message = value.get("message").and_then(Value::as_str);
        return match code {
            "transport_closed" => {
                "Служба AdaptiveDPI остановлена. Нажмите «Включить службу», чтобы запустить защиту."
                    .to_owned()
            }
            "uac_cancelled" => {
                "Операция отменена: для управления службой нужны права администратора (UAC)."
                    .to_owned()
            }
            "admin_required" | "access_denied" => {
                "Требуются права администратора. Подтвердите запрос UAC и повторите попытку."
                    .to_owned()
            }
            "service_not_installed" | "not_installed" => {
                "Служба AdaptiveDPI не установлена. Запустите установщик AdaptiveDPI-Setup.exe."
                    .to_owned()
            }
            "clash_profile_not_found" => {
                "Профиль Clash Verge не найден автоматически. Нажмите «Выбрать файл...» и укажите ваш .yaml профиль.".to_owned()
            }
            "control_unreachable" => {
                let detail = message.unwrap_or("контрольный сайт недоступен");
                format!("Калибровка прервана: {detail}")
            }
            "rolled_back"
            | "rollback_failed"
            | "signature_invalid"
            | "network_error"
            | "update_failed"
            | "timeout"
            | "invalid_state"
            | "invalid_action"
            | "cli_not_found"
            | "setup_manifest_unavailable" => {
                if let Some(msg) = message.filter(|m| !m.trim().is_empty()) {
                    msg.to_owned()
                } else {
                    trimmed.to_owned()
                }
            }
            _ => {
                if let Some(msg) = message {
                    if code.is_empty() {
                        msg.to_owned()
                    } else {
                        format!("{msg} ({code})")
                    }
                } else {
                    trimmed.to_owned()
                }
            }
        };
    }
    trimmed.to_owned()
}

/// Removes variation selectors, zero-width joiners, combining keycaps, skin-tone
/// modifiers, and tag characters, and converts regional-indicator flag pairs into
/// ASCII country codes (e.g. `[US]`) for clean `egui` text rendering.
#[must_use]
pub fn sanitize_ui_emoji(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
            && i + 1 < chars.len()
            && ('\u{1F1E6}'..='\u{1F1FF}').contains(&chars[i + 1])
        {
            let a = ((c as u32) - 0x1F1E6 + b'A' as u32) as u8 as char;
            let b = ((chars[i + 1] as u32) - 0x1F1E6 + b'A' as u32) as u8 as char;
            out.push('[');
            out.push(a);
            out.push(b);
            out.push(']');
            i += 2;
            continue;
        }
        let skip = matches!(
            c,
            '\u{FE0F}'
                | '\u{FE0E}'
                | '\u{200D}'
                | '\u{20E3}'
                | '\u{1F3FB}'..='\u{1F3FF}'
                | '\u{E0020}'..='\u{E007F}'
        );
        if !skip {
            out.push(c);
        }
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Formats `adpi-cli clash status --json` into a clear Russian summary.
#[must_use]
pub fn format_clash_status_summary(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw.trim()).ok()?;
    let patched = value
        .get("patched")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_rules = value
        .get("has_rules_section")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let malformed = value
        .get("malformed_markers")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rule_count = value
        .get("managed_rule_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let backup = value
        .get("backup_exists")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let profile = value.get("profile").and_then(Value::as_str).unwrap_or("?");

    let has_proxy_groups_section = value
        .get("has_proxy_groups_section")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_adaptive_group = value
        .get("has_adaptive_group")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fallback_group = value
        .get("fallback_group")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if malformed {
        return Some(format!(
            "В профиле `{profile}` повреждены маркеры AdaptiveDPI. Сначала восстановите из резервной копии."
        ));
    }
    if !has_rules {
        return Some(format!(
            "В профиле `{profile}` нет секции `rules:` — патчер не сможет добавить правила."
        ));
    }
    if patched {
        let backup_note = if backup { ", бэкап есть" } else { "" };
        if has_adaptive_group {
            let fb_note = fallback_group
                .map(|fb| format!(", авторезерв: {}", sanitize_ui_emoji(fb)))
                .unwrap_or_default();
            Some(format!(
                "Профиль настроен: {rule_count} правил → AdaptiveDPI{fb_note}{backup_note}."
            ))
        } else if fallback_group.is_some() {
            Some(format!(
                "Обнаружен старый DIRECT-патч ({rule_count} правил) без авторезерва{backup_note}. Нажмите «Обновить правила в файле», чтобы перейти на AdaptiveDPI."
            ))
        } else if has_proxy_groups_section {
            Some(format!(
                "В секции proxy-groups не найдена подходящая резервная группа — {rule_count} правил работают в прямом режиме DIRECT{backup_note}."
            ))
        } else {
            Some(format!(
                "В профиле нет секции proxy-groups — {rule_count} правил работают в прямом режиме DIRECT{backup_note}."
            ))
        }
    } else {
        Some(
            "Профиль найден, правила AdaptiveDPI ещё не добавлены. Нажмите «Добавить правила в файл»."
                .to_owned(),
        )
    }
}

/// Formats `adpi-cli clash patch` or `clash restore` text output into a clear Russian summary.
#[must_use]
pub fn format_clash_action_summary(is_restore: bool, raw: &str) -> Option<String> {
    let mut profile_path: Option<&str> = None;
    let mut changed = None;
    let mut rule_count = None;
    let mut backup = false;
    let mut has_adaptive_group = false;
    let mut fallback_group: Option<&str> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("profile:") {
            let p = v.trim();
            if !p.is_empty() {
                profile_path = Some(p);
            }
        } else if let Some(v) = trimmed.strip_prefix("changed:") {
            let val = v.trim();
            if val.eq_ignore_ascii_case("true") {
                changed = Some(true);
            } else if val.eq_ignore_ascii_case("false") {
                changed = Some(false);
            }
        } else if let Some(v) = if is_restore {
            trimmed.strip_prefix("removed_rules:")
        } else {
            trimmed.strip_prefix("managed_rules:")
        } {
            rule_count = v.trim().parse::<u64>().ok();
        } else if let Some(v) = if is_restore {
            trimmed.strip_prefix("restored_from_backup:")
        } else {
            trimmed.strip_prefix("backup_created:")
        } {
            backup = v.trim().eq_ignore_ascii_case("true");
        } else if let Some(v) = trimmed.strip_prefix("has_adaptive_group:") {
            has_adaptive_group = v.trim().eq_ignore_ascii_case("true");
        } else if let Some(v) = trimmed.strip_prefix("fallback_group:") {
            let fb = v.trim();
            if !fb.is_empty() && fb != "-" {
                fallback_group = Some(fb);
            }
        }
    }

    let changed = changed?;
    if is_restore {
        if !changed {
            Some(
                "Откат не требуется: правил AdaptiveDPI в этом файле не было, файл не изменён."
                    .to_owned(),
            )
        } else if backup {
            Some("Профиль полностью восстановлен из резервной копии (.adpi-backup).".to_owned())
        } else {
            let n = rule_count.unwrap_or(0);
            Some(format!("Откат выполнен: удалено {n} правил AdaptiveDPI."))
        }
    } else if changed {
        let n = rule_count.unwrap_or(0);
        let mut msg = if has_adaptive_group {
            let fb_note = fallback_group
                .map(|fb| format!(" (авторезерв: {})", sanitize_ui_emoji(fb)))
                .unwrap_or_default();
            format!(
                "Файл обновлён прямо на месте (ничего не скачивалось): {n} правил → AdaptiveDPI{fb_note}."
            )
        } else {
            format!(
                "Файл обновлён прямо на месте (ничего не скачивалось): добавлено {n} DIRECT-правил."
            )
        };
        if let Some(p) = profile_path {
            msg.push_str(&format!("\nФайл: {p}"));
            if backup {
                msg.push_str(&format!("\nРезервная копия: {p}.adpi-backup"));
            }
        } else if backup {
            msg.push_str("\nРезервная копия (.adpi-backup) создана рядом с файлом.");
        }
        msg.push_str("\nДальше: откройте Clash Verge и обновите этот профиль.");
        Some(msg)
    } else {
        Some("Этот файл уже настроен — новых изменений не потребовалось.".to_owned())
    }
}
