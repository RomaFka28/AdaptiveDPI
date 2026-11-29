//! Controller decisions and structured audit records.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{DomainName, FlowKey, StrategyId};

/// Outcome of policy evaluation for one flow.
///
/// Serialized with an adjacent tag so the wire format stays stable for IPC and
/// logs, for example: {"decision":"apply","value":"tcp_split"}.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", content = "value", rename_all = "snake_case")]
pub enum Decision {
    /// Send the packet unchanged.
    Direct,
    /// Apply the strategy and reinject the transformed packet.
    Apply(StrategyId),
    /// Apply the strategy as a bounded experiment.
    Probe(StrategyId),
    /// Send direct until the quarantine duration elapses.
    Quarantine(Duration),
}

/// Category of an audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    /// Service lifecycle transitions.
    Service,
    /// Configuration validation and apply results.
    Configuration,
    /// Flow classification outcome.
    Classification,
    /// Policy decision and strategy selection.
    Decision,
    /// Probe or health observation.
    Observation,
    /// Fail-open path or internal error.
    Fault,
}

/// One structured audit record.
///
/// Fields not relevant to a category stay empty. The record carries no packet
/// payload and no secrets, so it can be written to local logs as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Milliseconds since the Unix epoch, supplied by the caller.
    ///
    /// `0` is the existing sentinel for "wall-clock time unknown": the pipeline
    /// writes it when the clock panics instead of inventing the current
    /// instant. Consumers must not sort such records by timestamp — append
    /// order is the order of events, and the `pipeline.clock_errors` counter
    /// reports how many timestamps are unknown.
    pub timestamp_ms: u64,
    /// Category of the record.
    pub category: AuditCategory,
    /// Flow the record refers to, when applicable.
    pub flow: Option<FlowKey>,
    /// Canonical domain the record refers to, when applicable.
    pub domain: Option<DomainName>,
    /// Strategy the record refers to, when applicable.
    pub strategy: Option<StrategyId>,
    /// Short human-readable reason the event fired, when applicable.
    ///
    /// Callers must not place packet payloads or secrets here.
    pub reason: Option<String>,
}

impl AuditEvent {
    /// Creates a record with no flow, domain, strategy or reason context.
    #[must_use]
    pub const fn new(timestamp_ms: u64, category: AuditCategory) -> Self {
        Self {
            timestamp_ms,
            category,
            flow: None,
            domain: None,
            strategy: None,
            reason: None,
        }
    }

    /// Attaches a flow to the record.
    #[must_use]
    pub const fn with_flow(mut self, flow: FlowKey) -> Self {
        self.flow = Some(flow);
        self
    }

    /// Attaches a canonical domain to the record.
    #[must_use]
    pub fn with_domain(mut self, domain: DomainName) -> Self {
        self.domain = Some(domain);
        self
    }

    /// Attaches a strategy to the record.
    #[must_use]
    pub fn with_strategy(mut self, strategy: StrategyId) -> Self {
        self.strategy = Some(strategy);
        self
    }

    /// Attaches a short reason explaining why the event fired.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}
