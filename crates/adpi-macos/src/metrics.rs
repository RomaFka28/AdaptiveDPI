//! Thread-safe, redaction-safe structured metrics for the macOS backend.
//!
//! No hostnames, IP addresses, credentials, request headers, or traffic
//! payloads are ever stored here.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::policy::SlotMetrics;

/// Decision outcome counters derived from policy evaluations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionMetrics {
    /// Allowed explicit `direct` decisions.
    pub direct: u64,
    /// Unmatched hosts left direct (fail-open).
    pub unmatched: u64,
    /// Explicitly excluded hosts/CIDRs left direct.
    pub excluded: u64,
    /// Hosts matching WinDivert/unsupported strategies left direct.
    pub unsupported: u64,
    /// Malformed hosts left direct.
    pub invalid: u64,
}

/// Flow-level byte counters (aggregates only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteMetrics {
    /// Total upstream bytes forwarded.
    pub upstream: u64,
    /// Total downstream bytes forwarded.
    pub downstream: u64,
}

/// Passive flow outcome counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeMetrics {
    /// Flows completed cleanly.
    pub success: u64,
    /// Remote service errors (HTTP/app-level refusal, not network loss).
    pub service_failure: u64,
    /// DNS resolution failures.
    pub dns_failure: u64,
    /// TCP/transport failures (reset, timeout, unreachable).
    pub transport_failure: u64,
    /// Flows cancelled by caller or shutdown (never penalized).
    pub cancelled: u64,
    /// Flows interrupted by interface/path changes (never penalized).
    pub path_changed: u64,
    /// Indeterminate outcomes (never penalized).
    pub indeterminate: u64,
}

/// Configuration reload counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadMetrics {
    /// Reloads validated and atomically published.
    pub committed: u64,
    /// Reloads rejected without changing the active generation.
    pub rejected: u64,
}

/// Explicit active calibration counters (isolated from passive flow stats).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationMetrics {
    /// Total calibration probes executed.
    pub executed: u64,
    /// Recommendations independently confirmed.
    pub confirmed: u64,
    /// Recommendations rejected without confirmation or over budget.
    pub rejected: u64,
}

/// Serializable snapshot of all backend metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Current committed rule generation.
    pub generation: u64,
    /// Policy evaluation counts.
    pub decisions: DecisionMetrics,
    /// Physical slot occupancy counters.
    pub slots: SlotMetricsSnapshot,
    /// Aggregate forwarded bytes.
    pub bytes: ByteMetrics,
    /// Passive flow outcome counts.
    pub outcomes: OutcomeMetrics,
    /// Configuration reload counts.
    pub reloads: ReloadMetrics,
    /// Active calibration counts (kept separate from passive stats).
    pub calibration: CalibrationMetrics,
}

/// Serializable mirror of [`SlotMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotMetricsSnapshot {
    /// Leases currently held.
    pub active: u64,
    /// Highest occupancy since store creation.
    pub peak: u64,
    /// Successful reservations.
    pub acquired: u64,
    /// Released leases.
    pub released: u64,
    /// Refused due to capacity limit.
    pub full: u64,
}

impl From<SlotMetrics> for SlotMetricsSnapshot {
    fn from(m: SlotMetrics) -> Self {
        Self {
            active: m.active,
            peak: m.peak,
            acquired: m.acquired,
            released: m.released,
            full: m.full,
        }
    }
}

/// Lock-free atomic metrics store attached to one policy `Store`.
#[derive(Default)]
pub struct MetricsStore {
    direct: AtomicU64,
    unmatched: AtomicU64,
    excluded: AtomicU64,
    unsupported: AtomicU64,
    invalid: AtomicU64,
    bytes_upstream: AtomicU64,
    bytes_downstream: AtomicU64,
    outcome_success: AtomicU64,
    outcome_service_failure: AtomicU64,
    outcome_dns_failure: AtomicU64,
    outcome_transport_failure: AtomicU64,
    outcome_cancelled: AtomicU64,
    outcome_path_changed: AtomicU64,
    outcome_indeterminate: AtomicU64,
    reload_committed: AtomicU64,
    reload_rejected: AtomicU64,
    cal_executed: AtomicU64,
    cal_confirmed: AtomicU64,
    cal_rejected: AtomicU64,
}

impl MetricsStore {
    /// Record one policy decision category.
    pub fn record_decision(&self, reason: &str) {
        let counter = match reason {
            "direct" => &self.direct,
            "unmatched" => &self.unmatched,
            "excluded" => &self.excluded,
            "unsupported" => &self.unsupported,
            _ => &self.invalid,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Record aggregate bytes transferred for a flow direction.
    pub fn record_bytes(&self, upstream: u64, downstream: u64) {
        if upstream > 0 {
            self.bytes_upstream.fetch_add(upstream, Ordering::Relaxed);
        }
        if downstream > 0 {
            self.bytes_downstream
                .fetch_add(downstream, Ordering::Relaxed);
        }
    }

    /// Record one passive flow outcome.
    pub fn record_outcome(&self, outcome: crate::adaptive::FlowOutcome) {
        use crate::adaptive::FlowOutcome;
        let counter = match outcome {
            FlowOutcome::Success => &self.outcome_success,
            FlowOutcome::ServiceFailure => &self.outcome_service_failure,
            FlowOutcome::DnsFailure => &self.outcome_dns_failure,
            FlowOutcome::TransportFailure => &self.outcome_transport_failure,
            FlowOutcome::Cancelled => &self.outcome_cancelled,
            FlowOutcome::PathChanged => &self.outcome_path_changed,
            FlowOutcome::Indeterminate => &self.outcome_indeterminate,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a committed config reload.
    pub fn record_reload_committed(&self) {
        self.reload_committed.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected config reload.
    pub fn record_reload_rejected(&self) {
        self.reload_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an isolated calibration probe execution.
    pub fn record_calibration_probe(&self) {
        self.cal_executed.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an independently confirmed calibration recommendation.
    pub fn record_calibration_confirmed(&self) {
        self.cal_confirmed.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected calibration recommendation.
    pub fn record_calibration_rejected(&self) {
        self.cal_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Capture an immutable, redaction-safe snapshot.
    #[must_use]
    pub fn snapshot(&self, generation: u64, slots: SlotMetrics) -> MetricsSnapshot {
        MetricsSnapshot {
            generation,
            decisions: DecisionMetrics {
                direct: self.direct.load(Ordering::Relaxed),
                unmatched: self.unmatched.load(Ordering::Relaxed),
                excluded: self.excluded.load(Ordering::Relaxed),
                unsupported: self.unsupported.load(Ordering::Relaxed),
                invalid: self.invalid.load(Ordering::Relaxed),
            },
            slots: slots.into(),
            bytes: ByteMetrics {
                upstream: self.bytes_upstream.load(Ordering::Relaxed),
                downstream: self.bytes_downstream.load(Ordering::Relaxed),
            },
            outcomes: OutcomeMetrics {
                success: self.outcome_success.load(Ordering::Relaxed),
                service_failure: self.outcome_service_failure.load(Ordering::Relaxed),
                dns_failure: self.outcome_dns_failure.load(Ordering::Relaxed),
                transport_failure: self.outcome_transport_failure.load(Ordering::Relaxed),
                cancelled: self.outcome_cancelled.load(Ordering::Relaxed),
                path_changed: self.outcome_path_changed.load(Ordering::Relaxed),
                indeterminate: self.outcome_indeterminate.load(Ordering::Relaxed),
            },
            reloads: ReloadMetrics {
                committed: self.reload_committed.load(Ordering::Relaxed),
                rejected: self.reload_rejected.load(Ordering::Relaxed),
            },
            calibration: CalibrationMetrics {
                executed: self.cal_executed.load(Ordering::Relaxed),
                confirmed: self.cal_confirmed.load(Ordering::Relaxed),
                rejected: self.cal_rejected.load(Ordering::Relaxed),
            },
        }
    }
}
