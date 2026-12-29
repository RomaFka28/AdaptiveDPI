//! Pure domain models and projection helpers for the AdaptiveDPI desktop GUI.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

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
    /// Domain selection summaries embedded in the `status` payload.
    pub embedded_selection: Vec<SelectionEntry>,
    /// Redaction-ready JSON summary fields (kept as structured text).
    pub raw_service_name: Option<String>,
}

/// Parsed Clash Verge integration snapshot (from `adpi-cli clash status --json`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClashSnapshot {
    /// Whether Clash Verge status has been checked.
    pub checked: bool,
    /// Whether a Clash Verge profile was detected.
    pub detected: bool,
    /// Whether AdaptiveDPI DIRECT rules are currently patched into the profile.
    pub patched: bool,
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
        uptime_secs: value.get("uptime_secs").and_then(Value::as_u64),
        windivert: str_field(value, "windivert"),
        pipeline: str_field(value, "pipeline"),
        fatal: value
            .get("fatal")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        domains_count: value.get("domains").and_then(Value::as_u64),
        voice_game_state: str_field(value, "voice_game"),
        ..ServiceSnapshot::default()
    };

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
                .map(|s| !s.is_empty())
        })
        .unwrap_or(patched);
    let summary = value
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| value.get("state").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if patched {
                "DIRECT rules active".to_owned()
            } else if detected {
                "profile found (unpatched)".to_owned()
            } else {
                "not detected".to_owned()
            }
        });

    ClashSnapshot {
        checked: true,
        detected,
        patched,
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
            "not_attached" | "control_only" | "closing" | "paused" | "degraded" | "starting" => {
                PillStatus::Warning
            }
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

/// Builds the Expert Verdict Board from explicit selection data (falling back to embedded status data).
#[must_use]
pub fn build_verdict_board(
    snapshot: &ServiceSnapshot,
    selection: &[SelectionEntry],
) -> Vec<VerdictEntry> {
    let source = if selection.is_empty() {
        &snapshot.embedded_selection
    } else {
        selection
    };

    let mut rows: Vec<VerdictEntry> = source
        .iter()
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
        })
        .collect();

    rows.sort_by(|a, b| a.domain.cmp(&b.domain));
    rows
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
