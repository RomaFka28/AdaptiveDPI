//! Deterministic fake ports and the replay handler contract.
//!
//! Everything in this module is test support: the fakes never open a socket,
//! start a thread, sleep or load a driver, so a replay run is reproducible and
//! safe to execute in CI. Tasks 5-13 reuse the same fakes instead of inventing
//! their own.

pub mod clock;
pub mod metrics;
pub mod sink;
pub mod source;

use std::time::Duration;

use adpi_model::PacketRecord;

pub use clock::FakeClock;
pub use metrics::FakeMetrics;
pub use sink::FakePacketSink;
pub use source::{FakePacketSource, FakeSourceError};

use crate::{Clock, Metrics};

/// How the handler treated one replayed packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayDisposition {
    /// The packet continued on its original path without byte changes.
    Forwarded,
    /// The handler mutated the packet and reinjected it through the sink.
    Injected,
    /// The handler dropped the packet.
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
    pub fn inject(&mut self, packet: &PacketRecord) {
        self.sink.push(packet.clone());
    }
}

/// Handles one replayed packet.
///
/// Task 8 supplies the adapter that drives the pure pipeline through this trait,
/// so the replay harness does not depend on the pipeline module and the
/// pipeline does not depend on the fixtures. Implementations must be
/// deterministic: the harness gives them a fixed clock tick and no real I/O.
pub trait ReplayHandler {
    /// Handles one packet and reports what happened to it.
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition;
}
