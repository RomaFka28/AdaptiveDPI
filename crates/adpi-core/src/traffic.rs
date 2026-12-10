//! Per-(rule, IP, strategy) traffic ledger.
//!
//! Observability only: the ledger is filled from connection evidence and read
//! by the export. Selection and verdict code never read it, so traffic cannot
//! change a decision.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use adpi_model::StrategyId;

use crate::rules::RuleKey;
use crate::selection::{DomainTraffic, TrafficAttribution};

/// Identity of one traffic cell: the minimum `(host, IP, strategy)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrafficKey {
    /// Allowlist rule the flow was classified under.
    pub rule: RuleKey,
    /// Server address the flow actually used.
    pub ip: Ipv4Addr,
    /// Strategy the flow was using, taken from its evidence.
    pub strategy: StrategyId,
}

/// Measured traffic of one key plus the reasons bytes were lost.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficCell {
    /// Measured post-hello counters; kept even when losses are recorded.
    pub traffic: DomainTraffic,
    /// Unattributed events by reason, never mixed into the counters.
    pub losses: BTreeMap<TrafficAttribution, u64>,
    /// Monotonic sequence of the last write, for eviction.
    last_sequence: u64,
}

impl TrafficCell {
    /// Records one observed flow: its measured counters and, separately,
    /// any reason that part of it was lost.
    pub fn observe(&mut self, traffic: DomainTraffic, loss: Option<TrafficAttribution>) {
        if traffic.is_attributed() {
            self.traffic.client_packets = self
                .traffic
                .client_packets
                .saturating_add(traffic.client_packets);
            self.traffic.client_bytes_after_hello = self
                .traffic
                .client_bytes_after_hello
                .saturating_add(traffic.client_bytes_after_hello);
            self.traffic.server_packets = self
                .traffic
                .server_packets
                .saturating_add(traffic.server_packets);
            self.traffic.server_bytes_after_hello = self
                .traffic
                .server_bytes_after_hello
                .saturating_add(traffic.server_bytes_after_hello);
            self.traffic.saturated |= traffic.saturated;
            self.traffic.mark_attributed();
        }
        if let Some(reason) = loss {
            *self.losses.entry(reason).or_insert(0) += 1;
        }
    }
}

/// Bounded map of traffic cells with a global reason tally for events that
/// have no cell yet.
#[derive(Debug)]
pub struct TrafficLedger {
    capacity: usize,
    sequence: u64,
    cells: BTreeMap<TrafficKey, TrafficCell>,
    keyless_losses: BTreeMap<TrafficAttribution, u64>,
}

impl TrafficLedger {
    /// Creates a ledger bounded by `capacity` (zero keeps nothing).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            sequence: 0,
            cells: BTreeMap::new(),
            keyless_losses: BTreeMap::new(),
        }
    }

    /// Records one observed flow under its key.
    ///
    /// A keyless event (no cell and no measured traffic) increments only the
    /// global reason tally: a late event never creates a slot.
    pub fn observe(
        &mut self,
        key: TrafficKey,
        traffic: DomainTraffic,
        loss: Option<TrafficAttribution>,
    ) {
        if self.capacity == 0 || (!self.cells.contains_key(&key) && !traffic.is_attributed()) {
            // A keyless event is a reason tally, never a new slot.
            if let Some(reason) = loss {
                *self.keyless_losses.entry(reason).or_insert(0) += 1;
            }
            return;
        }
        if !self.cells.contains_key(&key) && self.cells.len() >= self.capacity {
            if let Some(oldest) = self
                .cells
                .iter()
                .min_by_key(|(_, cell)| cell.last_sequence)
                .map(|(key, _)| key.clone())
            {
                self.cells.remove(&oldest);
            }
        }
        self.sequence += 1;
        let cell = self.cells.entry(key).or_default();
        cell.observe(traffic, loss);
        cell.last_sequence = self.sequence;
    }

    /// Returns one cell.
    #[must_use]
    pub fn get(&self, key: &TrafficKey) -> Option<&TrafficCell> {
        self.cells.get(key)
    }

    /// Number of stored cells.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// True when no cell is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Losses recorded without a cell.
    #[must_use]
    pub fn keyless_losses(&self) -> &BTreeMap<TrafficAttribution, u64> {
        &self.keyless_losses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_model::DomainName;

    fn key(strategy: &str) -> TrafficKey {
        TrafficKey {
            rule: RuleKey::domain(DomainName::parse("example.com").expect("domain")),
            ip: Ipv4Addr::new(203, 0, 113, 7),
            strategy: StrategyId::new(strategy),
        }
    }

    fn measured(server: usize, client: usize) -> DomainTraffic {
        let mut traffic = DomainTraffic::default();
        traffic.attribute_server(server);
        traffic.attribute_client(client);
        traffic.mark_attributed();
        traffic
    }

    #[test]
    fn a_loss_reason_never_erases_measured_bytes() {
        let mut ledger = TrafficLedger::new(8);
        ledger.observe(key("a"), measured(900, 0), None);
        ledger.observe(
            key("a"),
            DomainTraffic::default(),
            Some(TrafficAttribution::IdleGap),
        );
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 900);
        assert_eq!(cell.losses.get(&TrafficAttribution::IdleGap), Some(&1));
    }

    #[test]
    fn an_old_flow_keeps_its_own_strategy() {
        let mut ledger = TrafficLedger::new(8);
        ledger.observe(key("a"), measured(100, 0), None);
        ledger.observe(key("b"), measured(200, 0), None);
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("a")
                .traffic
                .server_bytes_after_hello,
            100
        );
        assert_eq!(
            ledger
                .get(&key("b"))
                .expect("b")
                .traffic
                .server_bytes_after_hello,
            200
        );
    }

    #[test]
    fn a_late_event_creates_no_slot() {
        let mut ledger = TrafficLedger::new(8);
        ledger.observe(
            key("a"),
            DomainTraffic::default(),
            Some(TrafficAttribution::LateEvent),
        );
        assert!(ledger.get(&key("a")).is_none());
        assert_eq!(
            ledger.keyless_losses().get(&TrafficAttribution::LateEvent),
            Some(&1)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn the_ledger_is_bounded() {
        let mut ledger = TrafficLedger::new(2);
        for index in 0..3 {
            ledger.observe(key(&index.to_string()), measured(1, 0), None);
        }
        assert_eq!(ledger.len(), 2);
    }
}
