//! In-memory sink that records injected packets instead of sending them.

use std::convert::Infallible;

use adpi_model::PacketRecord;

use crate::PacketSink;

/// Packet sink that keeps every packet in memory.
///
/// The sink is the only place a replay handler can write, so a replay report can
/// prove which bytes (and how many) left the pipeline. Sending never fails.
#[derive(Debug, Default)]
pub struct FakePacketSink {
    sent: Vec<PacketRecord>,
}

impl FakePacketSink {
    /// Creates an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one packet without going through the trait.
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

    /// Consumes the sink and returns the recorded packets.
    #[must_use]
    pub fn into_sent(self) -> Vec<PacketRecord> {
        self.sent
    }
}

impl PacketSink for FakePacketSink {
    type Error = Infallible;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.push(packet.clone());
        Ok(())
    }
}
