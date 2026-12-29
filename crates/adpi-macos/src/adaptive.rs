//! Capability-gated adaptive circuit breaker, switch budget, and isolated
//! active calibration session.
//!
//! Uses `adpi_core::breaker::{Breaker, BreakerConfig, SwitchBudget}` directly
//! so cooldown, half-open single-flight probing, and switch budgets match the
//! shared Rust core.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

use adpi_core::breaker::{Breaker, BreakerConfig, CircuitBreaker, SwitchBudget};
use serde::{Deserialize, Serialize};

use crate::error::MacError;
use crate::profile::{evaluate_strategy_support, BackendMode};

/// Hard maximum number of distinct domains tracked in per-domain breakers.
pub const MAX_TRACKED_DOMAINS: usize = 1024;
/// Ordered Tier 0 candidates for automatic per-domain strategy selection.
pub const TIER0_CANDIDATES: &[&str] = &[
    "macos_tlsrec_midsld",
    "macos_tlsrec_sniext",
    "macos_clienthello_split",
    "direct",
];

const DOMAIN_BREAKER_CONFIG: BreakerConfig = BreakerConfig {
    failures: 2,
    window: Duration::from_secs(60),
    cooldown: Duration::from_secs(30),
    probe_timeout: Duration::from_secs(10),
};

fn normalize_domain(domain: &str) -> String {
    domain.trim().to_ascii_lowercase()
}

/// Hard maximum probes allowed in a single explicit calibration session.
pub const MAX_CALIBRATION_PROBES: u32 = 3;
/// Hard per-probe timeout for calibration, in milliseconds.
pub const MAX_CALIBRATION_PROBE_TIMEOUT_MS: u64 = 5_000;
/// Hard total byte budget across all probes + confirmation in one calibration session.
pub const MAX_CALIBRATION_TOTAL_BYTES: u64 = 262_144;

/// Classified outcome of one flow or probe.
///
/// Only `ServiceFailure` and `TransportFailure` count against a strategy's
/// breaker. `Cancelled`, `PathChanged`, and `Indeterminate` never penalize a
/// strategy. `DnsFailure` is tracked separately because switching TCP/TLS
/// strategies cannot fix DNS resolution failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowOutcome {
    /// Flow completed cleanly.
    Success,
    /// Remote service returned an error or application-level refusal.
    ServiceFailure,
    /// DNS lookup failed.
    DnsFailure,
    /// TCP/transport failure (reset, timeout, unreachable).
    TransportFailure,
    /// Flow was cancelled by user or shutdown (neutral).
    Cancelled,
    /// Network interface/path changed mid-flow (neutral).
    PathChanged,
    /// Outcome could not be determined reliably (neutral).
    Indeterminate,
}

impl FlowOutcome {
    /// Stable integer code for C ABI v1 extensions.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            1 => Some(Self::ServiceFailure),
            2 => Some(Self::DnsFailure),
            3 => Some(Self::TransportFailure),
            4 => Some(Self::Cancelled),
            5 => Some(Self::PathChanged),
            6 => Some(Self::Indeterminate),
            _ => None,
        }
    }

    /// Returns `true` only when the outcome should penalize the strategy breaker.
    #[must_use]
    pub const fn penalizes_strategy(self) -> bool {
        matches!(self, Self::ServiceFailure | Self::TransportFailure)
    }
}

/// Current breaker status snapshot for one strategy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerSnapshot {
    /// Strategy identifier.
    pub strategy_id: String,
    /// Breaker state label: `"closed"`, `"open"`, or `"half_open"`.
    pub state: &'static str,
    /// Failures currently inside the sliding window.
    pub failures_in_window: u32,
}

/// Per-strategy circuit breaker and switch budget registry.
pub struct AdaptiveEngine {
    config: BreakerConfig,
    state: Mutex<AdaptiveState>,
}

struct AdaptiveState {
    breakers: BTreeMap<String, Breaker>,
    domain_breakers: BTreeMap<(String, String), Breaker>,
    tracked_domains: BTreeSet<String>,
    switch_budget: SwitchBudget,
}

impl Default for AdaptiveEngine {
    fn default() -> Self {
        Self::new(BreakerConfig::default(), 6, Duration::from_secs(3_600))
    }
}

impl AdaptiveEngine {
    /// Create a new adaptive engine with explicit breaker and switch-budget config.
    #[must_use]
    pub fn new(config: BreakerConfig, max_switches: u32, switch_window: Duration) -> Self {
        Self {
            config,
            state: Mutex::new(AdaptiveState {
                breakers: BTreeMap::new(),
                domain_breakers: BTreeMap::new(),
                tracked_domains: BTreeSet::new(),
                switch_budget: SwitchBudget::new(max_switches, switch_window),
            }),
        }
    }

    /// Select the first healthy Tier 0 candidate for `domain`.
    ///
    /// Unmatched/excluded/invalid hosts (`!matched_for_bypass`) always fail open
    /// to `"direct"`. New domains beyond [`MAX_TRACKED_DOMAINS`] also fail open
    /// to `"direct"` so memory stays strictly bounded.
    #[must_use]
    pub fn select_for_domain(
        &self,
        domain: &str,
        matched_for_bypass: bool,
        now: Duration,
    ) -> &'static str {
        if !matched_for_bypass {
            return "direct";
        }
        let normalized = normalize_domain(domain);
        let Ok(mut guard) = self.state.lock() else {
            return "direct";
        };
        if !guard.tracked_domains.contains(&normalized)
            && guard.tracked_domains.len() >= MAX_TRACKED_DOMAINS
        {
            return "direct";
        }
        for &candidate in TIER0_CANDIDATES {
            let key = (normalized.clone(), candidate.to_owned());
            let permitted = match guard.domain_breakers.get_mut(&key) {
                Some(breaker) => breaker.permits(now),
                None => true,
            };
            if permitted {
                return candidate;
            }
        }
        "direct"
    }

    /// Record a passive flow outcome for `(domain, strategy_id)`.
    ///
    /// Returns `Ok(true)` if the per-domain breaker transitioned to `Open`.
    /// Neutral outcomes (`Cancelled`, `PathChanged`, `Indeterminate`) and
    /// `DnsFailure` are ignored.
    ///
    /// # Errors
    ///
    /// Returns a runtime error if the mutex is poisoned.
    pub fn record_domain_outcome(
        &self,
        domain: &str,
        strategy_id: &str,
        outcome: FlowOutcome,
        now: Duration,
    ) -> Result<bool, MacError> {
        let normalized = normalize_domain(domain);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MacError::Runtime("adaptive lock poisoned".into()))?;
        match outcome {
            FlowOutcome::Success => {
                let key = (normalized, strategy_id.to_owned());
                if let Some(breaker) = guard.domain_breakers.get_mut(&key) {
                    breaker.record_success(now);
                }
                Ok(false)
            }
            FlowOutcome::ServiceFailure | FlowOutcome::TransportFailure => {
                if !guard.tracked_domains.contains(&normalized) {
                    if guard.tracked_domains.len() >= MAX_TRACKED_DOMAINS {
                        return Ok(false);
                    }
                    guard.tracked_domains.insert(normalized.clone());
                }
                let key = (normalized, strategy_id.to_owned());
                let breaker = guard
                    .domain_breakers
                    .entry(key)
                    .or_insert_with(|| Breaker::new(DOMAIN_BREAKER_CONFIG));
                Ok(breaker.record_failure(now))
            }
            FlowOutcome::DnsFailure
            | FlowOutcome::Cancelled
            | FlowOutcome::PathChanged
            | FlowOutcome::Indeterminate => Ok(false),
        }
    }

    /// Number of distinct domains currently tracked in per-domain breakers.
    #[must_use]
    pub fn tracked_domain_count(&self) -> usize {
        self.state
            .lock()
            .map_or(0, |guard| guard.tracked_domains.len())
    }

    /// Choose the first capability-supported candidate whose breaker permits traffic.
    ///
    /// Returns `"direct"` if no candidate is supported by `mode` or all breakers
    /// are open (fail-open).
    pub fn select_candidate(
        &self,
        mode: BackendMode,
        candidates: &[String],
        now: Duration,
    ) -> String {
        let Ok(mut guard) = self.state.lock() else {
            return "direct".to_owned();
        };
        for id in candidates {
            if !evaluate_strategy_support(mode, id).supported {
                continue;
            }
            let breaker = guard
                .breakers
                .entry(id.clone())
                .or_insert_with(|| Breaker::new(self.config));
            if breaker.permits(now) {
                return id.clone();
            }
        }
        "direct".to_owned()
    }

    /// Record a passive flow outcome for `strategy_id`.
    ///
    /// Returns `Ok(true)` if the breaker transitioned to `Open`.
    /// Neutral outcomes (`Cancelled`, `PathChanged`, `Indeterminate`) and
    /// `DnsFailure` never open the breaker.
    ///
    /// # Errors
    ///
    /// Returns a runtime error if the mutex is poisoned.
    pub fn record_outcome(
        &self,
        strategy_id: &str,
        outcome: FlowOutcome,
        now: Duration,
    ) -> Result<bool, MacError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MacError::Runtime("adaptive lock poisoned".into()))?;
        let breaker = guard
            .breakers
            .entry(strategy_id.to_owned())
            .or_insert_with(|| Breaker::new(self.config));
        match outcome {
            FlowOutcome::Success => {
                breaker.record_success(now);
                Ok(false)
            }
            FlowOutcome::ServiceFailure | FlowOutcome::TransportFailure => {
                Ok(breaker.record_failure(now))
            }
            FlowOutcome::DnsFailure
            | FlowOutcome::Cancelled
            | FlowOutcome::PathChanged
            | FlowOutcome::Indeterminate => Ok(false),
        }
    }

    /// Consume one switch-budget slot if allowed.
    ///
    /// # Errors
    ///
    /// Returns a runtime error if the mutex is poisoned.
    pub fn try_record_switch(&self, now: Duration) -> Result<bool, MacError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MacError::Runtime("adaptive lock poisoned".into()))?;
        if !guard.switch_budget.allows(now) {
            return Ok(false);
        }
        guard.switch_budget.record(now);
        Ok(true)
    }

    /// Snapshot all tracked breakers for read-only diagnostics.
    #[must_use]
    pub fn snapshots(&self, now: Duration) -> Vec<BreakerSnapshot> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        guard
            .breakers
            .iter()
            .map(|(id, breaker)| {
                let state = match breaker.state() {
                    CircuitBreaker::Closed => "closed",
                    CircuitBreaker::Open(_) => "open",
                    CircuitBreaker::HalfOpen => "half_open",
                };
                BreakerSnapshot {
                    strategy_id: id.clone(),
                    state,
                    failures_in_window: breaker.failures_in_window(now),
                }
            })
            .collect()
    }
}

/// Hard-bounded budget for explicit active calibration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationBudget {
    /// Maximum probes allowed (capped at [`MAX_CALIBRATION_PROBES`]).
    pub max_probes: u32,
    /// Timeout per probe in ms (capped at [`MAX_CALIBRATION_PROBE_TIMEOUT_MS`]).
    pub per_probe_timeout_ms: u64,
    /// Maximum aggregate bytes across all probes (capped at [`MAX_CALIBRATION_TOTAL_BYTES`]).
    pub max_total_bytes: u64,
}

impl Default for CalibrationBudget {
    fn default() -> Self {
        Self {
            max_probes: MAX_CALIBRATION_PROBES,
            per_probe_timeout_ms: MAX_CALIBRATION_PROBE_TIMEOUT_MS,
            max_total_bytes: MAX_CALIBRATION_TOTAL_BYTES,
        }
    }
}

impl CalibrationBudget {
    /// Validate that caller-supplied limits never exceed hard safety caps.
    ///
    /// # Errors
    ///
    /// Returns a validation error if any limit is zero or exceeds its hard cap.
    pub fn validate(self) -> Result<(), MacError> {
        if self.max_probes == 0 || self.max_probes > MAX_CALIBRATION_PROBES {
            return Err(MacError::Validation(format!(
                "calibration max_probes {} outside 1..={MAX_CALIBRATION_PROBES}",
                self.max_probes
            )));
        }
        if self.per_probe_timeout_ms == 0
            || self.per_probe_timeout_ms > MAX_CALIBRATION_PROBE_TIMEOUT_MS
        {
            return Err(MacError::Validation(format!(
                "calibration per_probe_timeout_ms {} outside 1..={MAX_CALIBRATION_PROBE_TIMEOUT_MS}",
                self.per_probe_timeout_ms
            )));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > MAX_CALIBRATION_TOTAL_BYTES {
            return Err(MacError::Validation(format!(
                "calibration max_total_bytes {} outside 1..={MAX_CALIBRATION_TOTAL_BYTES}",
                self.max_total_bytes
            )));
        }
        Ok(())
    }
}

/// Decision produced when finalizing an isolated calibration session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CalibrationVerdict {
    /// Candidate succeeded in both initial probe and independent confirmation.
    Confirmed {
        /// Strategy ID confirmed safe to persist.
        strategy_id: String,
    },
    /// Rejected because no candidate passed independent confirmation or budget ran out.
    Rejected {
        /// Short machine-readable rejection reason.
        reason: &'static str,
    },
}

/// Explicit-command-only active calibration session.
///
/// Results are completely isolated from passive flow statistics until a
/// candidate is independently confirmed.
pub struct CalibrationSession {
    budget: CalibrationBudget,
    mode: BackendMode,
    probes_used: u32,
    bytes_used: u64,
    first_pass: Option<String>,
    confirmed: Option<String>,
}

impl CalibrationSession {
    /// Start a new isolated calibration session for `mode`.
    ///
    /// # Errors
    ///
    /// Returns a validation error if `budget` violates hard safety caps.
    pub fn start(mode: BackendMode, budget: CalibrationBudget) -> Result<Self, MacError> {
        budget.validate()?;
        Ok(Self {
            budget,
            mode,
            probes_used: 0,
            bytes_used: 0,
            first_pass: None,
            confirmed: None,
        })
    }

    /// Probes remaining before the session stops.
    #[must_use]
    pub const fn probes_remaining(&self) -> u32 {
        self.budget.max_probes.saturating_sub(self.probes_used)
    }

    /// Bytes remaining before the session stops.
    #[must_use]
    pub const fn bytes_remaining(&self) -> u64 {
        self.budget.max_total_bytes.saturating_sub(self.bytes_used)
    }

    /// Record one probe result within the session budget.
    ///
    /// The first successful supported candidate becomes pending confirmation;
    /// a second independent `Success` for that same candidate marks it confirmed.
    ///
    /// # Errors
    ///
    /// Returns a validation error if the probe exceeds budget limits, timeout,
    /// or attempts to test an unsupported strategy.
    pub fn record_probe(
        &mut self,
        strategy_id: &str,
        bytes: u64,
        elapsed_ms: u64,
        outcome: FlowOutcome,
        is_independent_confirmation: bool,
    ) -> Result<(), MacError> {
        if !evaluate_strategy_support(self.mode, strategy_id).supported {
            return Err(MacError::Validation(
                "calibration refused unsupported strategy".into(),
            ));
        }
        if self.probes_used >= self.budget.max_probes {
            return Err(MacError::Validation(
                "calibration probe budget exhausted".into(),
            ));
        }
        if elapsed_ms > self.budget.per_probe_timeout_ms {
            return Err(MacError::Validation(
                "calibration probe exceeded timeout".into(),
            ));
        }
        let next_bytes = self
            .bytes_used
            .checked_add(bytes)
            .ok_or_else(|| MacError::Validation("calibration byte counter overflow".into()))?;
        if next_bytes > self.budget.max_total_bytes {
            return Err(MacError::Validation(
                "calibration byte budget exhausted".into(),
            ));
        }
        self.probes_used += 1;
        self.bytes_used = next_bytes;

        if outcome == FlowOutcome::Success {
            if is_independent_confirmation && self.first_pass.as_deref() == Some(strategy_id) {
                self.confirmed = Some(strategy_id.to_owned());
            } else if !is_independent_confirmation && self.first_pass.is_none() {
                self.first_pass = Some(strategy_id.to_owned());
            }
        }
        Ok(())
    }

    /// Finalize the session. Never recommends an unconfirmed candidate.
    #[must_use]
    pub fn finish(self) -> CalibrationVerdict {
        if let Some(strategy_id) = self.confirmed {
            CalibrationVerdict::Confirmed { strategy_id }
        } else if self.first_pass.is_some() {
            CalibrationVerdict::Rejected {
                reason: "missing_independent_confirmation",
            }
        } else {
            CalibrationVerdict::Rejected {
                reason: "no_passing_candidate",
            }
        }
    }
}
