//! In-memory packet source with optional injected failure.

use std::collections::VecDeque;
use std::fmt;

use adpi_model::PacketRecord;

use crate::PacketSource;

/// Failure reported by FakePacketSource once the configured packet count is
/// reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeSourceError;

impl fmt::Display for FakeSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fake packet source failed on request")
    }
}

impl std::error::Error for FakeSourceError {}

/// Packet source that delivers queued packets in order and then shuts down.
///
/// A clean shutdown is Ok(None); failing_after makes the next call return
/// FakeSourceError instead, so a test can check that capture failures fail
/// open. After a failure the source stays shut down.
#[derive(Debug, Default)]
pub struct FakePacketSource {
    packets: VecDeque<PacketRecord>,
    received: usize,
    failure_at: Option<usize>,
    failed: bool,
}

impl FakePacketSource {
    /// Creates a source that delivers packets and then shuts down cleanly.
    #[must_use]
    pub fn new(packets: impl IntoIterator<Item = PacketRecord>) -> Self {
        Self {
            packets: packets.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Creates a source that fails instead of delivering packet
    /// successful_recvs + 1.
    ///
    /// The failure only fires while the queue still has a packet. If
    /// successful_recvs is greater than or equal to the number of queued
    /// packets the source shuts down cleanly and never fails; use
    /// failure_reachable before running a test that depends on the failure.
    #[must_use]
    pub fn failing_after(
        packets: impl IntoIterator<Item = PacketRecord>,
        successful_recvs: usize,
    ) -> Self {
        Self {
            failure_at: Some(successful_recvs),
            ..Self::new(packets)
        }
    }

    /// Returns the number of packets delivered so far.
    #[must_use]
    pub fn received(&self) -> usize {
        self.received
    }

    /// Returns the number of packets still queued.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.packets.len()
    }

    /// Returns true when the configured failure can still fire.
    ///
    /// The failure is reachable only if enough packets remain for
    /// successful_recvs receives; the following call then reports the error
    /// instead of a clean shutdown.
    #[must_use]
    pub fn failure_reachable(&self) -> bool {
        self.failure_at
            .is_some_and(|limit| !self.failed && limit <= self.received + self.packets.len())
    }
}

impl PacketSource for FakePacketSource {
    type Error = FakeSourceError;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        if let Some(limit) = self.failure_at {
            if !self.failed && self.received >= limit {
                self.failed = true;
                return Err(FakeSourceError);
            }
        }
        if self.failed {
            return Ok(None);
        }

        match self.packets.pop_front() {
            Some(packet) => {
                self.received += 1;
                Ok(Some(packet))
            }
            None => Ok(None),
        }
    }
}
