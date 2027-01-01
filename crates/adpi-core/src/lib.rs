//! Pure ports and controller contracts for AdaptiveDPI.
//!
//! Traits use only model types so Windows adapters, replay fakes and tests can
//! implement them without linking a driver. Domain classification and flow
//! tracking stay pure as well: they read captured bytes, never open a socket and
//! never query the system resolver.

#![forbid(unsafe_code)]

pub mod breaker;
pub mod classify;
pub mod decision;
pub mod domain_state;
pub mod flow_table;
pub mod health;
pub mod learned;
pub mod metric_names;
pub mod pipeline;
pub mod resolver;
pub mod rules;
pub mod scoring;
pub mod selection;
pub mod testing;
pub mod traffic;
pub mod traits;
pub mod verdicts;

pub use breaker::{
    Breaker, BreakerConfig, CircuitBreaker, ProbeBudget, SwitchBudget, DEFAULT_BREAKER_COOLDOWN,
    DEFAULT_BREAKER_FAILURES, DEFAULT_BREAKER_WINDOW, DEFAULT_MAX_SWITCHES_PER_HOUR,
    DEFAULT_PROBE_TIMEOUT, DEFAULT_SWITCH_WINDOW,
};
pub use classify::{
    classify_by_ip, classify_by_ip_at, classify_payload, Classification, ClassificationEvidence,
    DomainMatch, HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
};
pub use decision::{
    PipelineConfig, PipelineStep, QuicAction, QuicPipelineConfig, StrategySet,
    DEFAULT_HANDSHAKE_CAPACITY, MAX_DATA_PACKETS, MAX_FLOW_CAPACITY, MAX_HANDSHAKE_CAPACITY,
    MIN_FLOW_TTL,
};
pub use domain_state::{DomainState, SwitchHoldReason, WouldSwitch, WouldSwitchReason};
pub use flow_table::{
    FlowEntry, FlowTable, FlowTableConfig, FlowUpdate, DEFAULT_FLOW_CAPACITY, DEFAULT_FLOW_TTL,
};
pub use metric_names::{
    CounterId, ADAPTER_FAIL_OPEN_METRIC, ADAPTER_QUEUE_DROP_METRIC, HANDSHAKE_FAILURE_METRIC,
    HANDSHAKE_LATENCY_METRIC, HANDSHAKE_SUCCESS_METRIC, STRATEGY_SWITCH_METRIC,
};
pub use pipeline::{Pipeline, PipelineError, SinkDelivery};
pub use resolver::InMemoryResolver;
pub use rules::{DomainExclusion, RuleCandidates, RuleIndex, RuleKey, SuffixRule};
pub use scoring::{
    AttemptOutcome, StrategyScore, LATENCY_BUDGET, LATENCY_PENALTY_WEIGHT, MIN_SCORE_SAMPLES,
    WILSON_Z,
};
pub use selection::{
    DomainSelection, ProbeOutcome, SelectionPolicy, SelectionRuntime, SelectionStatus, Selector,
    SelectorController, SwitchReason, DEFAULT_DOMAIN_CAPACITY, DEFAULT_DOMAIN_TTL,
    DEFAULT_HYSTERESIS, DEFAULT_MAX_PROBES_PER_DOMAIN_PER_HOUR, DEFAULT_MIN_DWELL,
    MAX_PROBES_PER_DOMAIN_PER_HOUR,
};
pub use traits::{
    Clock, ConfigStore, Controller, DomainResolver, FlowProbeOwnership, HandshakeOutcome,
    IpFlowDecision, Metrics, MetricsDebug, PacketSink, PacketSource, ProbeToken,
};
