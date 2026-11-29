//! In-memory sink that records injected packets instead of sending them.

use std::fmt;

use adpi_model::PacketRecord;

use crate::PacketSink;

/// Failure reported by FakePacketSink once the configured successful send
/// count is reached.
///
/// A sink failure models a real reinjection error: the packet did not leave the
/// pipeline. The replay runner fail-opens the original packet after observing
/// it, so a failed write never drops traffic silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeSinkError;

impl fmt::Display for FakeSinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fake packet sink failed on request")
    }
}

impl std::error::Error for FakeSinkError {}

/// Packet sink that keeps every packet in memory.
///
/// The sink is the only place a replay handler can write, so a replay report
/// proves which bytes (and how many) left the pipeline. By default sending
/// never fails; failing_after makes exactly one later send return
/// FakeSinkError, after which the sink records normally again. That one-shot
/// failure keeps fail-open behavior testable and deterministic.
#[derive(Debug, Default)]
pub struct FakePacketSink {
    sent: Vec<PacketRecord>,
    failure_at: Option<usize>,
    fail_always: bool,
    successful_sends: usize,
    errors: usize,
}

impl FakePacketSink {
    /// Creates an empty sink that never fails.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a sink whose send fails once after successful_sends writes.
    ///
    /// The (successful_sends + 1)-th send returns FakeSinkError and writes
    /// nothing; later sends succeed. successful_sends = 0 fails the first send.
    /// If the run performs fewer than successful_sends + 1 sends, the failure
    /// never fires.
    #[must_use]
    pub fn failing_after(successful_sends: usize) -> Self {
        Self {
            failure_at: Some(successful_sends),
            ..Self::default()
        }
    }

    /// Creates a sink whose every send fails and writes nothing.
    #[must_use]
    pub fn failing_always() -> Self {
        Self {
            fail_always: true,
            ..Self::default()
        }
    }

    /// Records one packet without going through the trait.
    ///
    /// This bypasses the configured failure entirely; it exists for tests that
    /// only need to seed the sink.
    pub fn push(&mut self, packet: PacketRecord) {
        self.sent.push(packet);
    }

    /// Returns the recorded packets in send order.
    #[must_use]
    pub fn sent(&self) -> &[PacketRecord] {
        &self.sent
    }

    /// Returns the number of recorded packets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sent.len()
    }

    /// Returns true when nothing was sent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sent.is_empty()
    }

    /// Returns the number of sends that returned FakeSinkError.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.errors
    }

    /// Consumes the sink and returns the recorded packets.
    #[must_use]
    pub fn into_sent(self) -> Vec<PacketRecord> {
        self.sent
    }
}

impl PacketSink for FakePacketSink {
    type Error = FakeSinkError;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        if self.fail_always
            || self
                .failure_at
                .is_some_and(|limit| self.successful_sends >= limit)
        {
            self.failure_at = None;
            self.errors += 1;
            return Err(FakeSinkError);
        }
        self.successful_sends += 1;
        self.push(packet.clone());
        Ok(())
    }
}
