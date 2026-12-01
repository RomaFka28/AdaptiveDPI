//! Canonical names of the typed metrics shared by every layer.
//!
//! Producers live in different crates: the pipeline and the selector are pure
//! core code, the WinDivert adapter and the in-memory sink live in `adpi-win`.
//! Keeping the wire names here is what lets `adpi-win::MetricsSnapshot` map its
//! typed fields without an `adpi-core` → `adpi-win` dependency and without
//! duplicating string literals in each producer.
//!
//! Names are a contract: renaming one silently breaks the typed snapshot and
//! any future dashboard, so change them only together with the consumer.

/// Successful handshake completions.
///
/// Counted once per reported outcome by the bounded observer
/// (`Pipeline::finish_pending_handshake` -> `HandshakeOutcome::Success`) and
/// by the manual `Pipeline::record_success` compatibility path.
pub const HANDSHAKE_SUCCESS_METRIC: &str = "handshake.success";

/// Failed handshake completions.
///
/// Counted once per reported outcome by the bounded observer
/// (`Pipeline::finish_pending_handshake` for Reset, Timeout and Retransmit)
/// and by the manual `Pipeline::record_failure` compatibility path.
pub const HANDSHAKE_FAILURE_METRIC: &str = "handshake.failure";

/// Handshake latency observations, one per reported outcome.
///
/// Written by `Pipeline::finish_pending_handshake` after the outcome counter,
/// and by the manual record_success/record_failure compatibility path.
pub const HANDSHAKE_LATENCY_METRIC: &str = "handshake.latency";

/// Fail-open events in which the original packet was actually delivered.
///
/// This is the typed, delivered-only counter. `pipeline.fail_open` keeps
/// counting attempted fail-opens, and `pipeline.fail_open.failed` keeps
/// counting attempts whose fallback was not delivered.
pub const ADAPTER_FAIL_OPEN_METRIC: &str = "adapter.fail_open";

/// Real strategy switches.
///
/// Counted only when `DomainState::current` actually changes through an
/// adaptive decision; choosing the initial strategy, repairing candidates and
/// pure probes are not switches.
pub const STRATEGY_SWITCH_METRIC: &str = "strategy.switches";

/// Packets that were truly lost by the adapter queue.
///
/// A packet returned by the driver after the handle closed, a pending packet
/// whose reinjection on close failed, and an unsuccessful direct send of an
/// overflow/impostor/loopback packet are losses: it was already removed from
/// the driver and cannot be returned. A successful overflow-direct send is not
/// a drop.
pub const ADAPTER_QUEUE_DROP_METRIC: &str = "adapter.queue_drops";
