//! The replay scenario model: capture-ordered packets plus expected counters.

use adpi_model::PacketRecord;

/// One deterministic replay scenario.
///
/// Packets are replayed in vector order, exactly as a capture source would
/// deliver them, so duplicate and out-of-order sequences are expressed by the
/// order of the vector rather than by timing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayScenario {
    /// Packets in capture order.
    pub packets: Vec<PacketRecord>,
    /// Number of packets a correct pipeline reinjects through the sink.
    pub expected_injections: usize,
    /// Number of packets a correct pipeline drops.
    pub expected_drops: usize,
}

impl ReplayScenario {
    /// Creates a scenario that expects neither injections nor drops.
    #[must_use]
    pub fn new(packets: impl IntoIterator<Item = PacketRecord>) -> Self {
        Self {
            packets: packets.into_iter().collect(),
            expected_injections: 0,
            expected_drops: 0,
        }
    }

    /// Overrides the expected counters.
    #[must_use]
    pub fn expecting(mut self, injections: usize, drops: usize) -> Self {
        self.expected_injections = injections;
        self.expected_drops = drops;
        self
    }

    /// Returns the number of packets in capture order.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Returns true when the scenario carries no packets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}
