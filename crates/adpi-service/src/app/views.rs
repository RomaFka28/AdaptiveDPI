//! Selection and domain traffic JSON view types.

use super::{json, Value, SELECTION_STATUS_MAX_BYTES, SELECTION_STATUS_MAX_DOMAINS};

/// Serialisable selection state for status and doctor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionView {
    /// True, only after an explicit admin auto-switch enable command.
    pub auto_switch: bool,
    /// Active strategy and last switch reason per known domain.
    pub domains: Vec<DomainSelectionView>,
    /// Number of domains before bounding.
    pub total_domains: usize,
    /// True when domain rows were omitted to fit the IPC frame.
    pub truncated: bool,
    /// Global loss reasons that belong to no domain.
    pub traffic_losses: Vec<TrafficLossView>,
}

/// One domain's active strategy, switch reason and probe state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSelectionView {
    /// Canonical domain name, or the `ip-<address>` display label for an IPv4
    /// rule.
    pub domain: String,
    /// IPv4 address when the row was created by a CIDR rule, additive to the
    /// pre-existing `domain` field.
    pub ipv4: Option<String>,
    /// Active strategy; None means direct or not selected yet.
    pub active_strategy: Option<String>,
    /// Machine label of the last adaptive switch reason.
    pub last_switch_reason: Option<String>,
    /// Source of the domain name classification (e.g. `"tls_sni"`), omitted
    /// from JSON when absent.
    pub name_source: Option<String>,
    /// Number of real adaptive switches for this domain state.
    pub switches: u64,
    /// Probes charged against the rolling budget in the current window.
    pub probe_attempts: u32,
    /// Probe budget left in the current window.
    pub probe_budget_remaining: u32,
    /// Strategies currently quarantined by their breaker.
    pub quarantined: Vec<QuarantinedStrategyView>,
    /// Machine label of the last domain probe verdict.
    pub last_probe_outcome: String,
    /// What a real verdict/breaker-driven switch would do, shadow only.
    pub would_switch: Option<WouldSwitchView>,
    /// Reason the selector is holding the current strategy instead of switching.
    pub switch_hold_reason: Option<SwitchHoldReasonView>,
    /// Switch budget remaining in the current rolling window.
    pub switch_budget_remaining: u32,
    /// Minimum dwell time remaining in whole seconds.
    pub dwell_remaining_secs: u64,
    /// True while the fresh-success guard suppresses passive failover.
    pub success_guard_active: bool,
    /// Exponential sweep backoff remaining in whole seconds.
    pub sweep_backoff_remaining_secs: u64,
    /// Per-strategy handshake counters, bounded by the core snapshot.
    pub strategies: Vec<StrategySelectionView>,
    /// True when the per-domain strategy list was truncated.
    pub strategies_truncated: bool,
    /// Post-hello traffic summary, when the packet thread observed any.
    pub traffic: Option<DomainTrafficView>,
    /// Loss reasons of the matching traffic cells, never mixed into bytes.
    pub traffic_losses: Vec<TrafficLossView>,
}

/// One loss reason with its tally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficLossView {
    /// Stable machine label of the reason.
    pub reason: String,
    /// Number of events with that reason.
    pub count: u64,
}

/// One identity row of the paginated selection export.
#[derive(Default)]
pub(super) struct ExportRow {
    pub(super) configured: bool,
    pub(super) observed: bool,
    pub(super) view: Option<DomainSelectionView>,
}

impl ExportRow {
    pub(super) fn to_json(&self, domain: &str, ipv4: &Option<String>) -> Value {
        let mut value = match &self.view {
            Some(view) => view.to_json(),
            None => json!({
                "domain": domain,
                "ipv4": ipv4,
                "active_strategy": null,
                "last_switch_reason": null,
                "switches": 0,
                "probe_attempts": 0,
                "probe_budget_remaining": 0,
                "quarantined": [],
                "last_probe_outcome": "none",
                "would_switch": null,
                "switch_hold_reason": null,
                "switch_budget_remaining": 0,
                "dwell_remaining_secs": 0,
                "success_guard_active": false,
                "sweep_backoff_remaining_secs": 0,
                "strategies": [],
                "strategies_truncated": false,
                "traffic": null,
                "traffic_losses": [],
            }),
        };
        value["configured"] = json!(self.configured);
        value["observed"] = json!(self.observed);
        value
    }
}

/// One domain's measured post-hello traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainTrafficView {
    /// "attributed" or the reason why the counters are unknown.
    pub attribution: String,
    /// Outbound data packets after the ServerHello.
    pub client_packets: u64,
    /// Outbound payload bytes after the ServerHello.
    pub client_bytes_after_hello: u64,
    /// Inbound data packets after the ServerHello.
    pub server_packets: u64,
    /// Inbound payload bytes after the ServerHello.
    pub server_bytes_after_hello: u64,
    /// True when a counter was clamped at u64::MAX.
    pub saturated: bool,
}

/// Shadow projection of a switch that would have been applied.
///
/// Nothing here changes packet behaviour: the fields describe the candidate,
/// why the current strategy is blocked, and how much switch budget was left
/// when the projection was computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WouldSwitchView {
    /// Candidate the failover would pick, in configuration order.
    pub candidate: String,
    /// Machine label of the blocker: "verdict" or "breaker".
    pub reason: String,
    /// Evidence label, such as "tls_failing", "throttled" or "breaker".
    pub evidence: String,
    /// Switch budget left in the window at projection time.
    pub budget_remaining: u32,
    /// Seconds between the projection and the status snapshot.
    pub age_seconds: u64,
}

/// Reason why the current strategy is held instead of switching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchHoldReasonView {
    /// Machine label of the hold reason.
    pub reason: String,
    /// Remaining seconds when the hold is time-bounded (e.g. `dwell_active`).
    pub remaining_secs: Option<u64>,
}

/// Handshake counters for one strategy of one domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrategySelectionView {
    /// Strategy id.
    pub strategy: String,
    /// Recorded handshake attempts.
    pub attempts: u64,
    /// Successful handshake attempts.
    pub successes: u64,
    /// Success rate in parts-per-million; None before the first attempt.
    pub success_ppm: Option<u32>,
    /// EWMA handshake latency in microseconds; None before the first attempt.
    pub ttfb_micros: Option<u64>,
}

impl DomainSelectionView {
    /// Renders this row as the stable status/export JSON shape.
    pub(super) fn to_json(&self) -> Value {
        let mut value = json!({
            "domain": self.domain,
            "ipv4": self.ipv4,
            "active_strategy": self.active_strategy,
            "last_switch_reason": self.last_switch_reason,
            "switches": self.switches,
            "probe_attempts": self.probe_attempts,
            "probe_budget_remaining": self.probe_budget_remaining,
            "quarantined": self
                .quarantined
                .iter()
                .map(|entry| json!({
                    "strategy": entry.strategy,
                    "remaining_seconds": entry.remaining_seconds,
                }))
                .collect::<Vec<_>>(),
            "last_probe_outcome": self.last_probe_outcome,
            "would_switch": self.would_switch.as_ref().map(|would| json!({
                "candidate": would.candidate,
                "reason": would.reason,
                "evidence": would.evidence,
                "budget_remaining": would.budget_remaining,
                "age_seconds": would.age_seconds,
            })),
            "switch_hold_reason": self.switch_hold_reason.as_ref().map(|hold| json!({
                "reason": hold.reason,
                "remaining_secs": hold.remaining_secs,
            })),
            "switch_budget_remaining": self.switch_budget_remaining,
            "dwell_remaining_secs": self.dwell_remaining_secs,
            "success_guard_active": self.success_guard_active,
            "sweep_backoff_remaining_secs": self.sweep_backoff_remaining_secs,
            "strategies": self
                .strategies
                .iter()
                .map(|entry| json!({
                    "strategy": entry.strategy,
                    "attempts": entry.attempts,
                    "successes": entry.successes,
                    "success_ppm": entry.success_ppm,
                    "ttfb_micros": entry.ttfb_micros,
                }))
                .collect::<Vec<_>>(),
            "strategies_truncated": self.strategies_truncated,
            "traffic": self.traffic.as_ref().map(|traffic| json!({
                "attribution": traffic.attribution,
                "client_packets": traffic.client_packets,
                "client_bytes_after_hello": traffic.client_bytes_after_hello,
                "server_packets": traffic.server_packets,
                "server_bytes_after_hello": traffic.server_bytes_after_hello,
                "saturated": traffic.saturated,
            })),
            "traffic_losses": self
                .traffic_losses
                .iter()
                .map(|loss| json!({ "reason": loss.reason, "count": loss.count }))
                .collect::<Vec<_>>(),
        });
        if let Some(name_source) = &self.name_source {
            value["name_source"] = json!(name_source);
        }
        value
    }
}

/// One quarantined strategy and the remaining cooldown in whole seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedStrategyView {
    /// Quarantined strategy id.
    pub strategy: String,
    /// Remaining cooldown, rounded down to whole seconds.
    pub remaining_seconds: u64,
}

impl SelectionView {
    /// Builds a view that knows the unbounded total.
    pub fn new(auto_switch: bool, domains: Vec<DomainSelectionView>) -> Self {
        let total_domains = domains.len();
        Self {
            auto_switch,
            domains,
            total_domains,
            truncated: false,
            traffic_losses: Vec::new(),
        }
    }

    /// Bounds domain rows by count and approximate serialized bytes.
    ///
    /// The 64 KiB IPC frame must never be filled by selection diagnostics. The
    /// caller keeps the total and a truncated flag, so operators can tell that
    /// the list is partial instead of seeing a schema error.
    pub(super) fn bounded(mut self) -> Self {
        let total = self.domains.len();
        self.total_domains = total;
        self.truncated = false;
        let mut kept = Vec::new();
        let mut used = 0_usize;
        for domain in self.domains.drain(..) {
            let cost = domain.domain.len()
                + domain.ipv4.as_deref().map_or(0, str::len)
                + domain.active_strategy.as_deref().map_or(0, str::len)
                + domain.last_switch_reason.as_deref().map_or(0, str::len)
                + domain.name_source.as_deref().map_or(0, |s| s.len() + 20)
                + domain.last_probe_outcome.len()
                + domain
                    .quarantined
                    .iter()
                    .map(|entry| entry.strategy.len() + 48)
                    .sum::<usize>()
                + domain.would_switch.as_ref().map_or(0, |would| {
                    // Ключи и кавычки самого объекта плюс два числовых поля:
                    // 64 байта недооценивали вклад строки в 16 КиБ бюджет.
                    would.candidate.len() + would.reason.len() + would.evidence.len() + 192
                })
                + domain
                    .switch_hold_reason
                    .as_ref()
                    .map_or(0, |hold| hold.reason.len() + 64)
                + domain
                    .strategies
                    .iter()
                    .map(|entry| entry.strategy.len() + 64)
                    .sum::<usize>()
                // Traffic is deliberately not part of the cost: adding it
                // must never reduce the visible domains. Its fixed shape
                // stays well inside the hard IPC frame bound.
                + 96;
            if kept.len() >= SELECTION_STATUS_MAX_DOMAINS
                || used.saturating_add(cost) > SELECTION_STATUS_MAX_BYTES
            {
                self.truncated = true;
                break;
            }
            used += cost;
            kept.push(domain);
        }
        self.domains = kept;
        self
    }

    /// Renders the selection snapshot as the stable status/doctor JSON shape.
    pub(super) fn to_json(&self) -> Value {
        json!({
            "auto_switch": self.auto_switch,
            "domains": self
                .domains
                .iter()
                .map(DomainSelectionView::to_json)
                .collect::<Vec<_>>(),
            "total_domains": self.total_domains,
            "truncated": self.truncated,
            "traffic_losses": self
                .traffic_losses
                .iter()
                .map(|loss| json!({ "reason": loss.reason, "count": loss.count }))
                .collect::<Vec<_>>(),
        })
    }

    /// Renders only the admin confirmation summary, never the domain list.
    ///
    /// The empty list is a deliberate omission, not truncation: truncated stays
    /// false and details_omitted says why the list is empty. Reporting
    /// truncated=true here would claim data was cut for size when the caller
    /// never asked for the details.
    pub(super) fn summary_json(&self) -> Value {
        json!({
            "auto_switch": self.auto_switch,
            "domains": [],
            "total_domains": self.total_domains,
            "truncated": false,
            "details_omitted": self.total_domains > 0,
        })
    }
}

/// Maximum skipped-rule entries rendered into one IPC response.
///
/// The rule set stays complete in the runtime; only the diagnostics are
/// capped so a large rule set cannot push status or domains list past
/// MAX_FRAME_SIZE into a permanent response_too_large.
pub const SKIPPED_RULES_MAX_ENTRIES: usize = 32;
/// Soft byte budget for rendered skipped-rule entries.
pub const SKIPPED_RULES_MAX_BYTES: usize = 8 * 1024;
/// Maximum domain entries rendered into one domains list response.
pub const DOMAINS_LIST_MAX_ENTRIES: usize = 512;
/// Soft byte budget for the rendered domains list.
pub const DOMAINS_LIST_MAX_BYTES: usize = 16 * 1024;
/// Soft byte budget for one page of the selection export.
pub const SELECTION_EXPORT_MAX_BYTES: usize = 16 * 1024;

/// Bounded rendering of one diagnostic string list.
///
/// The total and the truncation flag are always reported next to the kept
/// entries, so a caller can tell a short list from a capped one and never
/// mistakes truncation for an empty rule set.
pub(super) struct BoundedList {
    pub(super) items: Vec<String>,
    pub(super) total: usize,
    pub(super) truncated: bool,
}

impl BoundedList {
    pub(super) fn new(
        items: impl IntoIterator<Item = String>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        let mut kept = Vec::new();
        let mut total = 0_usize;
        let mut used = 0_usize;
        let mut full = false;
        for item in items {
            total += 1;
            // Quotes, comma and the array overhead keep the estimate honest.
            let cost = item.len() + 4;
            if !full && kept.len() < max_entries && used.saturating_add(cost) <= max_bytes {
                used += cost;
                kept.push(item);
            } else {
                full = true;
            }
        }
        Self {
            truncated: kept.len() < total,
            items: kept,
            total,
        }
    }

    pub(super) fn skipped_rules(items: impl IntoIterator<Item = String>) -> Self {
        Self::new(items, SKIPPED_RULES_MAX_ENTRIES, SKIPPED_RULES_MAX_BYTES)
    }

    pub(super) fn domains(items: impl IntoIterator<Item = String>) -> Self {
        Self::new(items, DOMAINS_LIST_MAX_ENTRIES, DOMAINS_LIST_MAX_BYTES)
    }

    /// Suffix for prose fields such as the domains reason.
    pub(super) fn marker(&self) -> String {
        if self.truncated {
            format!(" ... ({} of {} shown)", self.items.len(), self.total)
        } else {
            String::new()
        }
    }
}
