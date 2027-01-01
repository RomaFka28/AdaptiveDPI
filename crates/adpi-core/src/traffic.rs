//! Per-(rule, IP, strategy) traffic ledger.
//!
//! Observability only: the ledger is filled from connection evidence and read
//! by the export. Selection and verdict code never read it, so traffic cannot
//! change a decision.
//!
//! The `after_hello` boundary is the observed ServerHello record: the
//! ClientHello, the ServerHello itself, fake/split copies and service segments
//! are not traffic. Everything after the record counts, including the TLS 1.3
//! encrypted handshake, but those bytes never feed `client_payload` or a
//! verdict. Retransmitted post-hello segments are counted again, so a counter
//! may overstate the wire bytes; the 120 s hint TTL is not extended to hide it.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_model::{FlowKey, StrategyId};

use crate::rules::RuleKey;
use crate::selection::{DomainTraffic, SelectionStatus, SelectionTraffic, TrafficAttribution};

/// TLS content type of a handshake record.
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
/// Handshake message type of a ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
/// Length of a TLS record header.
const TLS_RECORD_HEADER_LEN: usize = 5;

/// Returns the record total when the payload starts with a ClientHello.
fn client_hello_record_total(payload: &[u8]) -> Option<usize> {
    if payload.len() < 6
        || payload[0] != TLS_CONTENT_TYPE_HANDSHAKE
        || payload[1] != 3
        || payload[5] != HANDSHAKE_CLIENT_HELLO
    {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    (record_len >= 4).then_some(TLS_RECORD_HEADER_LEN + record_len)
}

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

/// Number of aggregate cells kept by the pipeline ledger.
pub const DEFAULT_TRAFFIC_CELLS: usize = 4_096;

/// Number of flows the packet path may stage before the ledger flushes one.
pub const DEFAULT_TRAFFIC_FLOWS: usize = 4_096;

/// Flows inspected when the staging bound forces an eviction.
///
/// The victim is the least recently seen of this bounded sample, taken in
/// hash-iteration order, so it is approximate LRU, not strict: a full map
/// costs O(1) per hello instead of a scan over every staged flow, and the
/// evicted flow is flushed with its bytes and an Evicted reason.
const STAGING_EVICTION_SAMPLE: usize = 256;

/// Idle time after which a staged flow is flushed with a reason.
///
/// It matches the 120 s hint TTL: the ledger does not extend it, and bytes
/// observed after it are reported as unattributed instead of a zero.
pub const DEFAULT_TRAFFIC_IDLE: Duration = Duration::from_secs(120);

/// One flow staged by the packet path.
///
/// The identity is captured once, at the ClientHello, so a later strategy
/// switch cannot move the flow bytes and no packet clones a rule or
/// strategy. Counters are plain u64 adds; the aggregate ledger is touched
/// only when the flow is flushed.
#[derive(Debug)]
struct FlowTraffic {
    key: TrafficKey,
    /// A ServerHello record was observed; post-boundary bytes are traffic.
    server_hello: bool,
    /// Bytes still inside a ServerHello record that spans segments.
    hello_tail: u64,
    /// Bytes still inside a ClientHello record sent after the boundary.
    ///
    /// A HelloRetryRequest is a ServerHello record, so the client sends a
    /// second hello after the boundary; it is not traffic.
    client_hello_tail: u64,
    traffic: DomainTraffic,
    losses: BTreeMap<TrafficAttribution, u64>,
    last_seen: Duration,
    client_fin: bool,
    server_fin: bool,
}

/// Outcome of one outbound payload for the traffic staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTraffic {
    /// The flow is staged; counters were updated or the payload is still
    /// before the ServerHello boundary.
    Staged,
    /// The payload starts with a ClientHello record: never traffic.
    Hello,
    /// The flow is no longer staged; the caller reports a loss reason.
    Missing,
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
            self.traffic.merge(traffic);
        }
        if let Some(reason) = loss {
            self.add_loss(reason, 1);
        }
    }

    /// Adds a loss tally without touching the measured counters.
    pub fn add_loss(&mut self, reason: TrafficAttribution, count: u64) {
        let entry = self.losses.entry(reason).or_insert(0);
        *entry = entry.saturating_add(count);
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
    flows: HashMap<FlowKey, FlowTraffic>,
    flow_capacity: usize,
    idle: Duration,
    /// Aggregate cells evicted by the capacity bound.
    cell_evictions: u64,
    /// Staged flows evicted by the staging bound.
    staging_evictions: u64,
    /// Sequence -> cell index, built on the first eviction and kept in step.
    eviction: BTreeMap<u64, TrafficKey>,
    eviction_active: bool,
}

impl TrafficLedger {
    /// Creates a ledger bounded by `capacity` (zero keeps nothing).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_flow_limits(capacity, DEFAULT_TRAFFIC_FLOWS, DEFAULT_TRAFFIC_IDLE)
    }

    /// Creates a ledger with explicit cell and staging bounds.
    #[must_use]
    pub fn with_flow_limits(capacity: usize, flow_capacity: usize, idle: Duration) -> Self {
        Self {
            capacity,
            sequence: 0,
            cells: BTreeMap::new(),
            keyless_losses: BTreeMap::new(),
            flows: HashMap::new(),
            flow_capacity,
            idle,
            cell_evictions: 0,
            staging_evictions: 0,
            eviction: BTreeMap::new(),
            eviction_active: false,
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
                self.note_keyless(reason, 1);
            }
            return;
        }
        let mut losses = BTreeMap::new();
        if let Some(reason) = loss {
            losses.insert(reason, 1);
        }
        self.commit(key, traffic, losses);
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

    /// Aggregate cells evicted by the capacity bound.
    ///
    /// Separate from [`Self::staging_evictions`]: they are different events.
    #[must_use]
    pub const fn cell_evictions(&self) -> u64 {
        self.cell_evictions
    }

    /// Staged flows evicted by the staging bound.
    #[must_use]
    pub const fn staging_evictions(&self) -> u64 {
        self.staging_evictions
    }

    /// Stages a flow under the identity it was classified with.
    ///
    /// The identity is cloned exactly once per flow, here; a repeated hello
    /// on the same 4-tuple flushes the previous incarnation first. When the
    /// staging is full the least recently seen flow is flushed as Evicted.
    pub fn on_hello(
        &mut self,
        flow: FlowKey,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        now: Duration,
    ) {
        if let Some(previous) = self.flows.remove(&flow) {
            self.flush_flow(previous, None);
        }
        if self.flow_capacity == 0 {
            return;
        }
        if self.flows.len() >= self.flow_capacity {
            // Under pressure the scan is bounded to a sample: evicting the
            // oldest of it keeps the packet path O(1) instead of O(flows).
            if let Some(oldest) = self
                .flows
                .iter()
                .take(STAGING_EVICTION_SAMPLE)
                .min_by_key(|(_, pending)| pending.last_seen)
                .map(|(flow, _)| *flow)
            {
                if let Some(previous) = self.flows.remove(&oldest) {
                    self.staging_evictions = self.staging_evictions.saturating_add(1);
                    self.flush_flow(previous, Some(TrafficAttribution::Evicted));
                }
            }
        }
        self.flows.insert(
            flow,
            FlowTraffic {
                key: TrafficKey {
                    rule: rule.clone(),
                    ip,
                    strategy: strategy.clone(),
                },
                server_hello: false,
                hello_tail: 0,
                client_hello_tail: 0,
                traffic: DomainTraffic::default(),
                losses: BTreeMap::new(),
                last_seen: now,
                client_fin: false,
                server_fin: false,
            },
        );
    }

    /// Marks the observed ServerHello record; only bytes after it are traffic.
    ///
    /// `record_total` is the record header plus its declared body. Bytes of
    /// the same segment that follow the record are traffic; a record that
    /// spans segments leaves a tail that later payloads consume first.
    /// Returns false when the flow is not staged, so the caller can report a
    /// reason instead of inventing a cell.
    pub fn on_server_hello(
        &mut self,
        flow: FlowKey,
        payload_len: usize,
        record_total: usize,
        now: Duration,
    ) -> bool {
        let Some(pending) = self.flows.get_mut(&flow) else {
            return false;
        };
        pending.last_seen = now;
        if pending.server_hello {
            // A retransmitted hello neither moves the boundary nor consumes
            // the hello tail a second time.
            return true;
        }
        pending.server_hello = true;
        if record_total < payload_len {
            pending.traffic.attribute_server(payload_len - record_total);
        } else {
            pending.hello_tail = u64::try_from(record_total - payload_len).unwrap_or(u64::MAX);
        }
        true
    }

    /// Counts inbound payload after the ServerHello boundary.
    ///
    /// Returns false when the flow is no longer staged: the caller reports a
    /// loss reason instead of inventing a slot.
    pub fn on_server_payload(&mut self, flow: FlowKey, payload_len: usize, now: Duration) -> bool {
        let Some(pending) = self.flows.get_mut(&flow) else {
            return false;
        };
        pending.last_seen = now;
        let mut bytes = u64::try_from(payload_len).unwrap_or(u64::MAX);
        if pending.hello_tail > 0 {
            let consumed = pending.hello_tail.min(bytes);
            pending.hello_tail -= consumed;
            bytes -= consumed;
        }
        if pending.server_hello && bytes > 0 {
            pending
                .traffic
                .attribute_server(usize::try_from(bytes).unwrap_or(usize::MAX));
        }
        true
    }

    /// Counts outbound payload after the ServerHello boundary.
    ///
    /// A ClientHello record is not traffic: a HelloRetryRequest is itself a
    /// ServerHello record, so the client answers with a second hello after
    /// the boundary, and a retransmission repeats the first. A record that
    /// spans segments is consumed before counting. Injected fake/split copies
    /// never reach this method: the packet path feeds it captured packets
    /// only.
    pub fn on_client_payload(
        &mut self,
        flow: FlowKey,
        payload: &[u8],
        now: Duration,
    ) -> ClientTraffic {
        let Some(pending) = self.flows.get_mut(&flow) else {
            return if client_hello_record_total(payload).is_some() {
                ClientTraffic::Hello
            } else {
                ClientTraffic::Missing
            };
        };
        pending.last_seen = now;
        if !pending.server_hello || pending.hello_tail > 0 {
            return ClientTraffic::Staged;
        }
        let mut bytes = payload.len();
        if pending.client_hello_tail > 0 {
            let remaining = usize::try_from(pending.client_hello_tail).unwrap_or(usize::MAX);
            let consumed = remaining.min(bytes);
            pending.client_hello_tail = pending
                .client_hello_tail
                .saturating_sub(u64::try_from(consumed).unwrap_or(u64::MAX));
            bytes -= consumed;
        } else if let Some(total) = client_hello_record_total(payload) {
            if total >= payload.len() {
                pending.client_hello_tail =
                    u64::try_from(total - payload.len()).unwrap_or(u64::MAX);
                return ClientTraffic::Hello;
            }
            bytes = payload.len() - total;
        }
        if bytes > 0 {
            pending.traffic.attribute_client(bytes);
        }
        ClientTraffic::Staged
    }

    /// Records a reason for bytes that could not be attributed.
    ///
    /// Without a cell the reason stays global: it is never assigned to a
    /// domain that did not carry the bytes.
    pub fn on_loss(&mut self, reason: TrafficAttribution) {
        self.note_keyless(reason, 1);
    }

    /// Half-close bookkeeping: a flow is flushed once both sides sent FIN.
    pub fn on_fin(&mut self, flow: FlowKey, from_server: bool, now: Duration) {
        let Some(pending) = self.flows.get_mut(&flow) else {
            return;
        };
        pending.last_seen = now;
        if from_server {
            pending.server_fin = true;
        } else {
            pending.client_fin = true;
        }
        let closed = pending.client_fin && pending.server_fin;
        if closed {
            if let Some(done) = self.flows.remove(&flow) {
                self.flush_flow(done, None);
            }
        }
    }

    /// Aborted flow: flush what was measured and forget the staging.
    pub fn on_rst(&mut self, flow: FlowKey) {
        if let Some(done) = self.flows.remove(&flow) {
            self.flush_flow(done, None);
        }
    }

    /// A reused 4-tuple: the old flow bytes belong to its old identity.
    pub fn on_flow_reused(&mut self, flow: FlowKey) {
        if let Some(done) = self.flows.remove(&flow) {
            self.flush_flow(done, None);
        }
    }

    /// Flushes idle staging with a reason and bounds the flow map.
    pub fn prune(&mut self, now: Duration) {
        let idle = self.idle;
        // Collect first, then flush: the map keeps its capacity instead of
        // being rebuilt and rehashed on every maintenance pass.
        let expired: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, pending)| now.saturating_sub(pending.last_seen) >= idle)
            .map(|(flow, _)| *flow)
            .collect();
        for flow in expired {
            if let Some(pending) = self.flows.remove(&flow) {
                let reason = if pending.server_hello {
                    TrafficAttribution::IdleGap
                } else {
                    TrafficAttribution::NoHello
                };
                self.flush_flow(pending, Some(reason));
            }
        }
    }

    /// Flushes every staged flow as measured.
    pub fn flush(&mut self) {
        let flows = std::mem::take(&mut self.flows);
        for (_, pending) in flows {
            self.flush_flow(pending, None);
        }
    }

    /// Builds the bounded traffic summary for the control plane.
    ///
    /// Aggregation is per rule, so the summary has at most one entry per
    /// configured or observed rule plus the global keyless reasons. Losses
    /// stay separate from the measured bytes.
    #[must_use]
    pub fn selection_traffic(&self) -> SelectionTraffic {
        let mut summary = SelectionTraffic {
            global_losses: self.keyless_losses.clone(),
            ..SelectionTraffic::default()
        };
        for (key, cell) in &self.cells {
            let traffic = summary.domains.entry(key.rule.clone()).or_default();
            traffic.merge(cell.traffic);
            if !cell.losses.is_empty() {
                let losses = summary.losses.entry(key.rule.clone()).or_default();
                for (reason, count) in &cell.losses {
                    let entry = losses.entry(*reason).or_insert(0u64);
                    *entry = entry.saturating_add(*count);
                }
            }
        }
        summary
    }

    /// Projects the aggregate into the selection status.
    pub fn project(&self, status: &mut SelectionStatus) {
        self.selection_traffic().project(status);
    }
    /// Adds a reason tally that belongs to no cell.
    fn note_keyless(&mut self, reason: TrafficAttribution, count: u64) {
        let entry = self.keyless_losses.entry(reason).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    /// Moves one staged flow into the aggregate and keeps its losses apart.
    fn flush_flow(&mut self, pending: FlowTraffic, reason: Option<TrafficAttribution>) {
        let FlowTraffic {
            key,
            server_hello,
            hello_tail,
            traffic,
            mut losses,
            ..
        } = pending;
        let mut traffic = traffic;
        // An incomplete ServerHello record leaves the boundary unproven: the
        // flow is not a measured zero and says NoHello instead.
        let incomplete_hello = server_hello && hello_tail > 0;
        if server_hello && !incomplete_hello {
            traffic.mark_attributed();
        }
        let reason = reason.or(if server_hello && !incomplete_hello {
            None
        } else {
            Some(TrafficAttribution::NoHello)
        });
        if let Some(reason) = reason {
            let entry = losses.entry(reason).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if traffic.is_attributed() {
            self.commit(key, traffic, losses);
        } else {
            for (reason, count) in losses {
                self.note_keyless(reason, count);
            }
        }
    }

    /// Writes a measured flow into its cell, evicting the least recently
    /// written cell when the bound is reached.
    fn commit(
        &mut self,
        key: TrafficKey,
        traffic: DomainTraffic,
        losses: BTreeMap<TrafficAttribution, u64>,
    ) {
        if self.capacity == 0 {
            for (reason, count) in losses {
                self.note_keyless(reason, count);
            }
            return;
        }
        if !self.cells.contains_key(&key) && self.cells.len() >= self.capacity {
            self.evict_one();
        }
        self.sequence = self.sequence.saturating_add(1);
        let sequence = self.sequence;
        let previous = self.cells.get(&key).map(|cell| cell.last_sequence);
        // Only pay for the index when eviction has already happened once.
        let indexed = self.eviction_active.then(|| key.clone());
        let cell = self.cells.entry(key).or_default();
        cell.observe(traffic, None);
        for (reason, count) in losses {
            cell.add_loss(reason, count);
        }
        cell.last_sequence = sequence;
        if let Some(indexed) = indexed {
            if let Some(previous) = previous {
                self.eviction.remove(&previous);
            }
            // At sequence saturation two writes can share one index key: the
            // later insert wins, the other cell stays unindexed, and eviction
            // falls back to one scan. The memory bound and the cell set stay
            // correct; strict LRU order is only not guaranteed after 2^64
            // writes, which is unreachable.
            self.eviction.insert(sequence, indexed);
        }
    }

    /// Evicts the least recently written cell.
    ///
    /// The index is built once, on the first eviction, and then kept in step
    /// with every write: eviction costs O(log n) instead of a full scan.
    fn evict_one(&mut self) {
        if !self.eviction_active {
            self.eviction_active = true;
            self.eviction = self
                .cells
                .iter()
                .map(|(key, cell)| (cell.last_sequence, key.clone()))
                .collect();
        }
        while let Some((sequence, key)) = self.eviction.pop_first() {
            if self
                .cells
                .get(&key)
                .is_some_and(|cell| cell.last_sequence == sequence)
            {
                self.cells.remove(&key);
                // The cell identity is gone, so the reason is global; it is
                // never assigned to another domain.
                self.cell_evictions = self.cell_evictions.saturating_add(1);
                self.note_keyless(TrafficAttribution::Evicted, 1);
                return;
            }
        }
        // Defensive fallback: keep the bound even if the index lost an entry.
        if let Some(oldest) = self
            .cells
            .iter()
            .min_by_key(|(_, cell)| cell.last_sequence)
            .map(|(key, _)| key.clone())
        {
            self.cells.remove(&oldest);
            self.cell_evictions = self.cell_evictions.saturating_add(1);
            self.note_keyless(TrafficAttribution::Evicted, 1);
        }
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

    fn flow(port: u16) -> FlowKey {
        FlowKey::new(
            Ipv4Addr::new(192, 0, 2, 10).into(),
            Ipv4Addr::new(203, 0, 113, 7).into(),
            port,
            443,
            adpi_model::Protocol::Tcp,
        )
    }

    fn hello(ledger: &mut TrafficLedger, flow: FlowKey, strategy: &str) {
        let key = key(strategy);
        ledger.on_hello(flow, &key.rule, key.ip, &key.strategy, Duration::ZERO);
    }

    #[test]
    fn bytes_before_the_server_hello_are_not_traffic() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_000);
        hello(&mut ledger, f, "a");
        ledger.on_server_payload(f, 1_000, Duration::from_millis(1));
        ledger.flush();
        assert!(
            ledger.get(&key("a")).is_none(),
            "pre-hello bytes must not create an attributed cell"
        );
        assert_eq!(
            ledger.keyless_losses().get(&TrafficAttribution::NoHello),
            Some(&1),
            "the flow ended without a ServerHello and says so"
        );
    }

    #[test]
    fn the_server_hello_record_is_not_traffic() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_001);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 500, Duration::from_millis(2));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 500);
        assert_eq!(cell.traffic.server_packets, 1);
    }

    #[test]
    fn a_fragmented_server_hello_is_consumed_before_counting() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_002);
        hello(&mut ledger, f, "a");
        // The record is 9 bytes but only 5 arrived: 4 are still inside it.
        ledger.on_server_hello(f, 5, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 4, Duration::from_millis(2));
        ledger.on_server_payload(f, 100, Duration::from_millis(3));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 100);
    }

    #[test]
    fn a_server_hello_only_flow_is_a_measured_zero() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_003);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("the hello creates the cell");
        assert_eq!(
            cell.traffic.attribution,
            Some(TrafficAttribution::Attributed),
            "a hello with no bytes is measured zero, not unattributed"
        );
        assert_eq!(cell.traffic.server_bytes_after_hello, 0);
    }

    #[test]
    fn client_bytes_are_counted_only_after_the_server_hello() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_004);
        hello(&mut ledger, f, "a");
        ledger.on_client_payload(f, &[0x17; 700], Duration::from_millis(1));
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(2));
        ledger.on_client_payload(f, &[0x17; 700], Duration::from_millis(3));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.client_bytes_after_hello, 700);
        assert_eq!(cell.traffic.client_packets, 1);
    }

    /// A ClientHello record: handshake type 1 inside a handshake record.
    fn client_hello(len: usize) -> Vec<u8> {
        let mut record = vec![0u8; len];
        record[0] = 22;
        record[1] = 3;
        record[2] = 3;
        let body = u16::try_from(len - 5).expect("fits");
        record[3..5].copy_from_slice(&body.to_be_bytes());
        record[5] = 1;
        record
    }

    #[test]
    fn a_client_hello_after_the_server_hello_is_not_traffic() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_012);
        hello(&mut ledger, f, "a");
        // HelloRetryRequest: it is a ServerHello record, so the boundary is set.
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_client_payload(f, &client_hello(72), Duration::from_millis(2));
        ledger.on_client_payload(f, &[0x17; 700], Duration::from_millis(3));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(
            cell.traffic.client_bytes_after_hello, 700,
            "the second ClientHello is not client traffic"
        );
    }

    #[test]
    fn a_fragmented_client_hello_after_the_server_hello_is_not_traffic() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_013);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        let hello = client_hello(100);
        ledger.on_client_payload(f, &hello[..60], Duration::from_millis(2));
        ledger.on_client_payload(f, &hello[60..], Duration::from_millis(3));
        ledger.on_client_payload(f, &[0x17; 10], Duration::from_millis(4));
        ledger.flush();
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("cell")
                .traffic
                .client_bytes_after_hello,
            10
        );
    }

    #[test]
    fn a_retransmitted_server_hello_does_not_consume_the_tail_twice() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_014);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 5, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 4, Duration::from_millis(2));
        // The same hello segment arrives again after the tail was consumed.
        ledger.on_server_hello(f, 5, 9, Duration::from_millis(3));
        ledger.on_server_payload(f, 100, Duration::from_millis(4));
        ledger.flush();
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("cell")
                .traffic
                .server_bytes_after_hello,
            100,
            "the hello tail is consumed once"
        );
    }

    #[test]
    fn an_incomplete_server_hello_is_not_a_silent_zero() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_018);
        hello(&mut ledger, f, "a");
        // The record is 9 bytes but only 5 arrived and the flow ends.
        ledger.on_server_hello(f, 5, 9, Duration::from_millis(1));
        ledger.flush();
        assert!(
            ledger.get(&key("a")).is_none(),
            "an unproven boundary is not a measured zero"
        );
        assert_eq!(
            ledger.keyless_losses().get(&TrafficAttribution::NoHello),
            Some(&1)
        );
    }

    #[test]
    fn evictions_are_counted_per_level() {
        let mut cells = TrafficLedger::new(1);
        cells.observe(key("a"), measured(1, 0), None);
        cells.observe(key("b"), measured(1, 0), None);
        assert_eq!(cells.cell_evictions(), 1);
        assert_eq!(cells.staging_evictions(), 0);

        let mut staging = TrafficLedger::with_flow_limits(8, 1, DEFAULT_TRAFFIC_IDLE);
        hello(&mut staging, flow(40_019), "a");
        hello(&mut staging, flow(40_020), "b");
        assert_eq!(staging.staging_evictions(), 1);
        assert_eq!(staging.cell_evictions(), 0);
    }

    #[test]
    fn a_half_closed_flow_keeps_attributing_the_response() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_021);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_fin(f, false, Duration::from_millis(2));
        ledger.on_server_payload(f, 500, Duration::from_millis(3));
        ledger.on_fin(f, true, Duration::from_millis(4));
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("cell")
                .traffic
                .server_bytes_after_hello,
            500,
            "the first FIN must not flush the still-open direction"
        );
    }

    #[test]
    fn a_prune_before_the_idle_boundary_keeps_the_flow_staged() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_022);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::ZERO);
        ledger.on_server_payload(f, 100, Duration::from_millis(1));
        ledger.prune(Duration::from_secs(1));
        assert!(
            ledger.get(&key("a")).is_none(),
            "a prune before the idle bound is not a flush"
        );
        ledger.on_server_payload(f, 200, Duration::from_millis(2));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 300);
        assert!(cell.losses.is_empty(), "an early prune is not a loss");
    }

    #[test]
    fn a_reset_flushes_the_measured_bytes_immediately() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_023);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::ZERO);
        ledger.on_server_payload(f, 100, Duration::from_millis(1));
        ledger.on_rst(f);
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("a reset flushes the staging")
                .traffic
                .server_bytes_after_hello,
            100
        );
    }

    #[test]
    fn a_new_hello_incarnation_keeps_the_old_strategy() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_005);
        hello(&mut ledger, f, "old");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 100, Duration::from_millis(2));
        // The selector switched; the same 4-tuple starts a new incarnation
        // under the new strategy.
        hello(&mut ledger, f, "new");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(3));
        ledger.on_server_payload(f, 200, Duration::from_millis(4));
        ledger.flush();
        assert_eq!(
            ledger
                .get(&key("old"))
                .expect("old cell")
                .traffic
                .server_bytes_after_hello,
            100,
            "the old flow stays under the strategy it started with"
        );
        assert_eq!(
            ledger
                .get(&key("new"))
                .expect("new cell")
                .traffic
                .server_bytes_after_hello,
            200
        );
    }

    #[test]
    fn an_idle_flow_is_flushed_with_a_reason_and_keeps_its_bytes() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_006);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 900, Duration::from_millis(2));
        ledger.prune(DEFAULT_TRAFFIC_IDLE + Duration::from_millis(3));
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 900);
        assert_eq!(
            cell.losses.get(&TrafficAttribution::IdleGap),
            Some(&1),
            "the idle gap is visible, not a silent drop"
        );
    }

    #[test]
    fn a_cleanly_closed_flow_has_no_loss_reason() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_007);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 300, Duration::from_millis(2));
        ledger.on_fin(f, true, Duration::from_millis(3));
        ledger.on_fin(f, false, Duration::from_millis(4));
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, 300);
        assert!(cell.losses.is_empty());
    }

    #[test]
    fn one_half_close_keeps_counting_the_other_direction() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_008);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_fin(f, true, Duration::from_millis(2));
        ledger.on_server_payload(f, 50, Duration::from_millis(3));
        ledger.flush();
        assert_eq!(
            ledger
                .get(&key("a"))
                .expect("cell")
                .traffic
                .server_bytes_after_hello,
            50,
            "a server FIN does not stop attribution"
        );
    }

    #[test]
    fn a_bounded_staging_eviction_is_visible() {
        let mut ledger = TrafficLedger::with_flow_limits(8, 1, DEFAULT_TRAFFIC_IDLE);
        let first = flow(40_009);
        let second = flow(40_010);
        hello(&mut ledger, first, "a");
        ledger.on_server_hello(first, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(first, 10, Duration::from_millis(2));
        hello(&mut ledger, second, "b");
        let cell = ledger.get(&key("a")).expect("the evicted flow is flushed");
        assert_eq!(cell.traffic.server_bytes_after_hello, 10);
        assert_eq!(cell.losses.get(&TrafficAttribution::Evicted), Some(&1));
    }

    #[test]
    fn a_saturated_flow_reports_saturation() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_011);
        hello(&mut ledger, f, "a");
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, usize::MAX, Duration::from_millis(2));
        ledger.on_server_payload(f, usize::MAX, Duration::from_millis(3));
        ledger.flush();
        let cell = ledger.get(&key("a")).expect("cell");
        assert_eq!(cell.traffic.server_bytes_after_hello, u64::MAX);
        assert!(cell.traffic.saturated, "a clamp is flagged, not silent");
    }

    #[test]
    fn an_ipv6_event_is_a_reason_not_a_domain() {
        let mut ledger = TrafficLedger::new(8);
        ledger.on_loss(TrafficAttribution::Ipv6);
        assert!(ledger.is_empty(), "IPv6 must not invent a TLS host");
        assert_eq!(
            ledger.keyless_losses().get(&TrafficAttribution::Ipv6),
            Some(&1)
        );
    }

    #[test]
    fn a_cidr_rule_is_keyed_by_its_ipv4_rule() {
        let mut ledger = TrafficLedger::new(8);
        let f = flow(40_020);
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let rule = RuleKey::ipv4(ip);
        ledger.on_hello(f, &rule, ip, &StrategyId::new("a"), Duration::ZERO);
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.flush();
        let key = TrafficKey {
            rule: RuleKey::ipv4(ip),
            ip,
            strategy: StrategyId::new("a"),
        };
        assert!(
            ledger.get(&key).is_some(),
            "the IPv4 rule stays an IPv4 key, not a made-up domain"
        );
    }

    #[test]
    fn the_ledger_evicts_the_least_recently_written_cell() {
        let mut ledger = TrafficLedger::new(1);
        ledger.observe(key("a"), measured(1, 0), None);
        ledger.observe(key("b"), measured(2, 0), None);
        assert!(ledger.get(&key("a")).is_none(), "the old cell is evicted");
        assert_eq!(
            ledger
                .get(&key("b"))
                .expect("new cell")
                .traffic
                .server_bytes_after_hello,
            2
        );
        assert_eq!(ledger.cell_evictions(), 1);
    }

    #[test]
    fn the_ledger_is_bounded() {
        let mut ledger = TrafficLedger::new(2);
        for index in 0..3 {
            ledger.observe(key(&index.to_string()), measured(1, 0), None);
        }
        assert_eq!(ledger.len(), 2);
        assert_eq!(
            ledger.keyless_losses().get(&TrafficAttribution::Evicted),
            Some(&1),
            "an evicted cell is reported, never silently lost"
        );
    }

    fn domain_selection(domain: &str, ipv4: Option<Ipv4Addr>) -> crate::selection::DomainSelection {
        crate::selection::DomainSelection {
            domain: DomainName::parse(domain).expect("domain"),
            ipv4,
            active_strategy: Some(StrategyId::new("split")),
            last_switch_reason: None,
            name_source: None,
            switches: 3,
            probe_attempts: 1,
            probe_budget_remaining: 5,
            quarantined: Vec::new(),
            last_probe_outcome: crate::selection::ProbeOutcome::None,
            would_switch: None,
            switch_hold_reason: None,
            switch_budget_remaining: 0,
            dwell_remaining_secs: 0,
            success_guard_active: false,
            sweep_backoff_remaining_secs: 0,
            strategies: Vec::new(),
            strategies_truncated: false,
            traffic: DomainTraffic::default(),
            traffic_losses: BTreeMap::new(),
        }
    }

    #[test]
    fn a_projection_merges_cells_by_domain_and_by_ipv4_rule() {
        let mut ledger = TrafficLedger::new(8);
        let example = RuleKey::domain(DomainName::parse("example.com").expect("domain"));
        let other = RuleKey::domain(DomainName::parse("other.example").expect("domain"));
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        for (index, server) in [10usize, 20].into_iter().enumerate() {
            let f = flow(41_000 + u16::try_from(index).expect("fits"));
            let ip = Ipv4Addr::new(198, 51, 100, u8::try_from(index).expect("fits") + 1);
            ledger.on_hello(f, &example, ip, &StrategyId::new("split"), Duration::ZERO);
            ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
            ledger.on_server_payload(f, server, Duration::from_millis(2));
            ledger.flush();
        }
        let f = flow(41_002);
        ledger.on_hello(f, &other, ip, &StrategyId::new("split"), Duration::ZERO);
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 7, Duration::from_millis(2));
        ledger.flush();
        let f = flow(41_003);
        ledger.on_hello(
            f,
            &RuleKey::ipv4(ip),
            ip,
            &StrategyId::new("split"),
            Duration::ZERO,
        );
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, 3, Duration::from_millis(2));
        ledger.flush();
        ledger.on_loss(TrafficAttribution::Unclassified);

        let mut status = SelectionStatus {
            auto_switch: true,
            now: Duration::ZERO,
            domains: vec![
                domain_selection("example.com", None),
                domain_selection("other.example", None),
                domain_selection("ip-203.0.113.7", Some(ip)),
            ],
            traffic_losses: BTreeMap::new(),
        };
        ledger.project(&mut status);

        assert_eq!(
            status.domains[0].traffic.server_bytes_after_hello, 30,
            "all IPs of a domain rule are merged",
        );
        assert_eq!(status.domains[1].traffic.server_bytes_after_hello, 7);
        assert_eq!(
            status.domains[2].traffic.server_bytes_after_hello, 3,
            "an IPv4 rule projects under its own identity"
        );
        assert_eq!(
            status.traffic_losses.get(&TrafficAttribution::Unclassified),
            Some(&1),
            "global reasons stay global"
        );
    }

    #[test]
    fn a_projection_never_changes_a_decision_field() {
        let domain = DomainName::parse("example.com").expect("domain");
        let rule = RuleKey::domain(domain.clone());
        let mut status = SelectionStatus {
            auto_switch: true,
            now: Duration::from_secs(5),
            domains: vec![domain_selection("example.com", None)],
            traffic_losses: BTreeMap::new(),
        };
        let before = status.clone();

        // Huge, saturated and unattributed shapes in one ledger.
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let f = flow(41_010);
        let mut ledger = TrafficLedger::new(8);
        ledger.on_hello(f, &rule, ip, &StrategyId::new("split"), Duration::ZERO);
        ledger.on_server_hello(f, 9, 9, Duration::from_millis(1));
        ledger.on_server_payload(f, usize::MAX, Duration::from_millis(2));
        ledger.on_server_payload(f, usize::MAX, Duration::from_millis(3));
        ledger.on_client_payload(f, &[0x17; 64], Duration::from_millis(4));
        ledger.on_loss(TrafficAttribution::IdleGap);
        ledger.flush();
        ledger.project(&mut status);

        assert!(
            status.domains[0].traffic.saturated,
            "the projection really moved traffic"
        );
        let mut stripped = status.clone();
        stripped.domains[0].traffic = DomainTraffic::default();
        stripped.domains[0].traffic_losses = BTreeMap::new();
        stripped.traffic_losses = BTreeMap::new();
        assert_eq!(stripped, before, "only traffic fields may change");
    }
}
