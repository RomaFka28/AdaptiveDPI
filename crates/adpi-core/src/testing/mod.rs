//! Deterministic fake ports, the replay handler contract and the replay runner.
//!
//! Everything in this module is test support: the fakes never open a socket,
//! start a thread, sleep or load a driver, so a replay run is reproducible and
//! safe to execute in CI. The scenario, report and runner live here (not in a
//! test target) so Tasks 5-13 can reuse them instead of copying code.

pub mod clock;
pub mod metrics;
pub mod replay;
pub mod sink;
pub mod source;

use std::time::Duration;

use adpi_model::PacketRecord;

pub use clock::FakeClock;
pub use metrics::FakeMetrics;
pub use replay::{
    run_replay, run_replay_with_source, run_replay_with_source_and_sink, ReplayReport,
    ReplayScenario, MAX_REPLAY_PACKETS, REPLAY_TICK,
};
pub use sink::{FakePacketSink, FakeSinkError};
pub use source::{FakePacketSource, FakeSourceError};

use crate::{Clock, Metrics, PacketSink};

/// How the handler treated one replayed packet.
///
/// The disposition is a claim, not evidence: the runner checks the sink records
/// written while handling the packet and counts a violation when the claim and
/// the bytes disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayDisposition {
    /// The packet continued on its original path without byte changes.
    ///
    /// The handler must write the original packet exactly once to the sink. A
    /// Forwarded disposition with no write, or with different bytes, is an
    /// egress violation and fails the replay gate.
    Forwarded,
    /// The handler emitted one or more replacement packets through the sink.
    ///
    /// One input may produce several outputs (for example a split), so the
    /// report counts writes rather than dispositions. An Injected disposition
    /// with no write is an egress violation.
    Injected,
    /// The handler dropped the packet and wrote nothing.
    ///
    /// A fail-open MVP pipeline never drops traffic on purpose, so a replay
    /// report reads zero here. The variant exists so a handler that does drop is
    /// counted instead of silently losing packets.
    Dropped,
}

/// Ports available to a replay handler.
///
/// The harness owns the fakes, so a handler cannot move time by itself or reach
/// a real adapter: it can read the clock and the counters and write to the fake
/// sink.
#[derive(Debug)]
pub struct ReplayContext<'a> {
    clock: &'a FakeClock,
    metrics: &'a FakeMetrics,
    sink: &'a mut FakePacketSink,
}

impl<'a> ReplayContext<'a> {
    /// Creates a context over the fakes owned by the replay harness.
    #[must_use]
    pub fn new(
        clock: &'a FakeClock,
        metrics: &'a FakeMetrics,
        sink: &'a mut FakePacketSink,
    ) -> Self {
        Self {
            clock,
            metrics,
            sink,
        }
    }

    /// Returns the clock port.
    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        self.clock
    }

    /// Returns the metrics port.
    #[must_use]
    pub fn metrics(&self) -> &dyn Metrics {
        self.metrics
    }

    /// Returns the monotonic time of the packet being handled.
    #[must_use]
    pub fn now(&self) -> Duration {
        self.clock.now()
    }

    /// Writes a packet to the fake sink.
    ///
    /// Returns the sink result. After a sink error, the runner attempts to
    /// forward the original only if no real output has reached the sink for
    /// this capture. Even one delivered real fragment prevents a retry of the
    /// original. Synthetic impostor packets still allow fallback.
    pub fn inject(&mut self, packet: &PacketRecord) -> Result<(), FakeSinkError> {
        self.sink.send(packet)
    }
}

/// Handles one replayed packet.
///
/// Implementations may wrap a pure pipeline, but the replay harness itself does
/// not depend on the pipeline module and the pipeline does not depend on the
/// fixtures. Implementations must be deterministic: the harness gives them a
/// fixed clock tick and no real I/O.
///
/// Egress contract: a Forwarded packet must be written unchanged exactly once, an
/// Injected packet must write at least one record that differs from the input,
/// and a Dropped packet must not be written. The runner verifies that contract
/// per packet and counts any disagreement as an egress violation.
pub trait ReplayHandler {
    /// Handles one packet and reports what happened to it.
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition;
}
