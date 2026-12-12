//! Reusable deterministic replay scenario, report and runner.
//!
//! The runner lives in the library so every task and test target can reuse the
//! same accounting. It only talks to the fake ports: no socket, thread, sleep or
//! driver is involved, and time advances by a fixed tick per packet.

use std::collections::BTreeMap;
use std::time::Duration;

use adpi_model::PacketRecord;

use crate::testing::{
    FakeClock, FakeMetrics, FakePacketSink, FakePacketSource, ReplayContext, ReplayDisposition,
    ReplayHandler,
};
use crate::{Clock, Metrics, PacketSink, PacketSource};

/// Fake-clock advance applied before every packet.
///
/// A fixed tick keeps handlers that read time deterministic: the same scenario
/// always observes the same timestamps without any real sleep.
pub const REPLAY_TICK: Duration = Duration::from_millis(1);

/// Default bound on source packet reads in one run.
///
/// A scenario normally ends when its source shuts down. A buggy or perpetual
/// source would otherwise hang CI, so the runner stops after this many packets
/// and marks the report as limit-reached. Scenarios larger than this raise the
/// bound through ReplayScenario::with_packet_limit.
pub const MAX_REPLAY_PACKETS: usize = 10_000;

/// One deterministic replay scenario.
///
/// Packets are replayed in vector order, exactly as a capture source would
/// deliver them, so duplicate and out-of-order sequences are expressed by the
/// order of the vector rather than by timing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayScenario {
    /// Packets in capture order.
    ///
    /// The runner verifies that a source delivers these exact records in this
    /// order, so a scenario is also the statement of what was captured.
    pub packets: Vec<PacketRecord>,
    /// Number of packets a correct pipeline writes during Injected dispositions.
    ///
    /// One input can produce several outputs, so this counts sink writes, not
    /// inputs.
    pub expected_injections: usize,
    /// Number of packets a correct pipeline drops.
    pub expected_drops: usize,
    /// Maximum number of source packets the runner processes in one run.
    ///
    /// The default bounds a perpetual source and still leaves room for every
    /// declared packet. A run that reaches this limit fails the gate.
    pub max_packets: usize,
}

impl Default for ReplayScenario {
    fn default() -> Self {
        Self {
            packets: Vec::new(),
            expected_injections: 0,
            expected_drops: 0,
            max_packets: MAX_REPLAY_PACKETS,
        }
    }
}

impl ReplayScenario {
    /// Creates a scenario that expects neither injections nor drops.
    #[must_use]
    pub fn new(packets: impl IntoIterator<Item = PacketRecord>) -> Self {
        let packets: Vec<PacketRecord> = packets.into_iter().collect();
        Self {
            max_packets: MAX_REPLAY_PACKETS.max(packets.len().saturating_add(1)),
            packets,
            ..Self::default()
        }
    }

    /// Overrides the expected injection and drop counters.
    #[must_use]
    pub fn expecting(mut self, injections: usize, drops: usize) -> Self {
        self.expected_injections = injections;
        self.expected_drops = drops;
        self
    }

    /// Overrides the maximum number of source packets processed in one run.
    ///
    /// Set this in tests that prove the bound itself. The limit must exceed the
    /// number of packets a healthy source delivers, otherwise the run is marked
    /// as limit-reached and fails the gate.
    #[must_use]
    pub fn with_packet_limit(mut self, max_packets: usize) -> Self {
        self.max_packets = max_packets;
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

/// Observed outcome of one replay run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayReport {
    /// Packets delivered by the source before it shut down.
    pub processed: usize,
    /// Packets the handler forwarded unchanged and the runner verified.
    pub forwarded: usize,
    /// Sink writes produced by Injected dispositions (one input may write
    /// several packets).
    pub injected: usize,
    /// Packets the handler dropped without writing to the sink.
    pub dropped: usize,
    /// Total packets actually written to the sink, forwarded and injected.
    pub emitted: usize,
    /// Source failures observed before the source shut down.
    pub source_errors: usize,
    /// Sink failures observed while handling packets.
    pub sink_errors: usize,
    /// Packets the runner fail-opened after a sink failure.
    pub fail_open: usize,
    /// Packets whose egress contradicted the reported disposition.
    pub egress_violations: usize,
    /// Packets read from the source that did not match the scenario packet at
    /// the same index, including bytes and capture metadata.
    ///
    /// This is about ingress, not egress: it catches a source that delivers
    /// packets the scenario never declared, duplicates one, skips one or
    /// reorders them, even when the counters happen to add up.
    pub source_violations: usize,
    /// True when the runner stopped at the scenario packet limit.
    pub packet_limit_reached: bool,
    /// Packets actually written to the sink, in emission order.
    pub emitted_packets: Vec<PacketRecord>,
    /// Final counter values, harness counters included.
    pub metrics: BTreeMap<String, u64>,
    /// Duration observations recorded during the run, in order.
    pub observations: Vec<(String, Duration)>,
    /// Monotonic time spent in the run, measured on the fake clock.
    pub elapsed: Duration,
}

impl ReplayReport {
    /// Returns true when the run matches the scenario and stayed self-consistent.
    ///
    /// The run must be complete before the counters mean anything: every
    /// scenario packet replayed, the packet limit not reached, and no capture or
    /// sink failure. The gate also compares what actually left the pipeline:
    /// injected writes must equal the expectation, dropped packets must match,
    /// and the total emission count must equal forwarded plus injected writes.
    ///
    /// Ingress is checked too: every packet the source delivered must be the
    /// scenario packet at that index, so a source that replaces, duplicates,
    /// skips or reorders packets fails the gate even when its counters match.
    #[must_use]
    pub fn expectations_met(&self, scenario: &ReplayScenario) -> bool {
        self.processed == scenario.len()
            && !self.packet_limit_reached
            && self.source_errors == 0
            && self.sink_errors == 0
            && self.egress_violations == 0
            && self.source_violations == 0
            && self.injected == scenario.expected_injections
            && self.dropped == scenario.expected_drops
            && self.emitted == self.forwarded + self.injected
    }
}

/// Replays a scenario through a handler and returns the observed counters.
pub fn run_replay(scenario: &ReplayScenario, handler: &mut dyn ReplayHandler) -> ReplayReport {
    run_replay_with_source(
        scenario,
        handler,
        &mut FakePacketSource::new(scenario.packets.iter().cloned()),
    )
}

/// Replays a scenario through a handler using an explicit packet source.
///
/// The source is expected to deliver the scenario packets in order. A packet
/// that differs from the scenario packet at the same index is counted as a
/// source violation, so a hand-built source cannot silently replay other
/// traffic and still pass the gate.
pub fn run_replay_with_source<S: PacketSource>(
    scenario: &ReplayScenario,
    handler: &mut dyn ReplayHandler,
    source: &mut S,
) -> ReplayReport {
    let mut sink = FakePacketSink::new();
    run_replay_with_source_and_sink(scenario, handler, source, &mut sink)
}

/// Replays a scenario with explicit source and sink ports.
///
/// The runner owns the clock and the metrics. A test supplies the source and
/// the sink when it needs to inject a capture failure or a reinjection failure.
///
/// A sink error during handling triggers fail-open: the runner writes the
/// captured packet unchanged after the handler returns (unless the handler
/// already did), counts the packet as forwarded, and keeps the sink error in the
/// report so the run cannot pass the gate silently.
///
/// Ingress is verified like in [`run_replay_with_source`]: every packet the
/// source delivers must be the scenario packet at the same index.
pub fn run_replay_with_source_and_sink<S: PacketSource>(
    scenario: &ReplayScenario,
    handler: &mut dyn ReplayHandler,
    source: &mut S,
    sink: &mut FakePacketSink,
) -> ReplayReport {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    metrics.increment("replay.scenario_packets", scenario.len() as u64);
    let started = clock.now();
    let first_sink_emission = sink.len();
    let mut report = ReplayReport::default();

    loop {
        if report.processed >= scenario.max_packets {
            match source.recv() {
                Ok(None) => break,
                Ok(Some(_)) => {
                    report.packet_limit_reached = true;
                    metrics.increment("replay.packet_limit_reached", 1);
                    break;
                }
                Err(_) => {
                    report.source_errors += 1;
                    metrics.increment("replay.source_errors", 1);
                    break;
                }
            }
        }

        let packet = match source.recv() {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(_) => {
                report.source_errors += 1;
                metrics.increment("replay.source_errors", 1);
                break;
            }
        };

        clock.advance(REPLAY_TICK);
        report.processed += 1;
        metrics.increment("replay.packets", 1);

        // The packet is still handled so the rest of the accounting stays
        // truthful, but a mismatch with the declared capture fails the gate.
        if scenario.packets.get(report.processed - 1) != Some(&packet) {
            report.source_violations += 1;
            metrics.increment("replay.source_violations", 1);
        }

        let first_emission = sink.len();
        let errors_before = sink.error_count();
        let disposition = {
            let mut context = ReplayContext::new(&clock, &metrics, sink);
            handler.handle(&packet, &mut context)
        };
        let sink_errors = sink.error_count() - errors_before;
        report.sink_errors += sink_errors;

        if sink_errors > 0 {
            metrics.increment("replay.sink_errors", sink_errors as u64);
            let (already_forwarded, prior_emissions) = {
                let emissions = sink.sent().get(first_emission..).unwrap_or(&[]);
                (emissions.last() == Some(&packet), emissions.len())
            };
            // Writes that succeeded before the fault are real injections; the
            // original packet that ends the packet's egress is the fail-open
            // forward.
            if already_forwarded {
                report.injected += prior_emissions.saturating_sub(1);
            } else {
                report.injected += prior_emissions;
            }

            let forwarded_ok = already_forwarded || sink.send(&packet).is_ok();
            if forwarded_ok {
                report.fail_open += 1;
                report.forwarded += 1;
                metrics.increment("replay.fail_open", 1);
            } else {
                report.sink_errors += 1;
                report.egress_violations += 1;
                metrics.increment("replay.sink_errors", 1);
                metrics.increment("replay.egress_violations", 1);
            }
            continue;
        }

        let emissions = sink.sent().get(first_emission..).unwrap_or(&[]);
        let egress_ok = match disposition {
            ReplayDisposition::Forwarded => emissions.len() == 1 && emissions[0] == packet,
            ReplayDisposition::Injected => {
                !emissions.is_empty() && emissions.iter().any(|record| record != &packet)
            }
            ReplayDisposition::Dropped => emissions.is_empty(),
        };
        if !egress_ok {
            report.egress_violations += 1;
            metrics.increment("replay.egress_violations", 1);
            continue;
        }

        match disposition {
            ReplayDisposition::Forwarded => report.forwarded += 1,
            ReplayDisposition::Injected => report.injected += emissions.len(),
            ReplayDisposition::Dropped => report.dropped += 1,
        }
    }

    report.emitted_packets = sink
        .sent()
        .get(first_sink_emission..)
        .unwrap_or(&[])
        .to_vec();
    report.emitted = report.emitted_packets.len();
    report.metrics = metrics.counters();
    report.observations = metrics.observations();
    report.elapsed = clock.now() - started;
    report
}

#[cfg(test)]
mod tests {
    use adpi_model::PacketAddr;

    use super::*;

    fn packet(marker: u8) -> PacketRecord {
        PacketRecord::new(vec![marker, 0, 0, 0], PacketAddr::outbound())
    }

    struct ForwardNothing;

    impl ReplayHandler for ForwardNothing {
        fn handle(
            &mut self,
            _packet: &PacketRecord,
            _context: &mut ReplayContext<'_>,
        ) -> ReplayDisposition {
            ReplayDisposition::Forwarded
        }
    }

    #[test]
    fn forwarded_packet_without_a_write_fails_the_gate() {
        let scenario = ReplayScenario::new(vec![packet(1)]);
        let report = run_replay(&scenario, &mut ForwardNothing);

        assert_eq!(report.egress_violations, 1);
        assert_eq!(report.emitted, 0);
        assert!(!report.expectations_met(&scenario));
    }

    struct MutatingHandler;

    impl ReplayHandler for MutatingHandler {
        fn handle(
            &mut self,
            packet: &PacketRecord,
            context: &mut ReplayContext<'_>,
        ) -> ReplayDisposition {
            let mut changed = packet.clone();
            changed.bytes_mut()[0] ^= 0xff;
            let _ = context.inject(&changed);
            ReplayDisposition::Injected
        }
    }

    #[test]
    fn source_packet_with_other_capture_metadata_fails_the_gate() {
        let captured = packet(3);
        let mut other_addr = captured.clone();
        other_addr.addr.if_idx = 7;
        let scenario = ReplayScenario::new(vec![captured]);
        let mut source = FakePacketSource::new(vec![other_addr]);

        let report = run_replay_with_source(&scenario, &mut ForwardNothing, &mut source);

        assert_eq!(
            report.source_violations, 1,
            "identical bytes with different capture metadata are not the captured packet"
        );
        assert!(!report.expectations_met(&scenario));
    }

    struct UnchangedInjection;

    impl ReplayHandler for UnchangedInjection {
        fn handle(
            &mut self,
            packet: &PacketRecord,
            context: &mut ReplayContext<'_>,
        ) -> ReplayDisposition {
            let _ = context.inject(packet);
            ReplayDisposition::Injected
        }
    }

    #[test]
    fn injected_unchanged_packet_fails_the_gate() {
        let scenario = ReplayScenario::new(vec![packet(4)]).expecting(1, 0);
        let report = run_replay(&scenario, &mut UnchangedInjection);

        assert_eq!(report.egress_violations, 1);
        assert!(!report.expectations_met(&scenario));
    }

    #[test]
    fn persistent_sink_failure_is_not_hidden() {
        let original = packet(5);
        let scenario = ReplayScenario::new(vec![original.clone()]);
        let mut source = FakePacketSource::new(vec![original]);
        let mut sink = FakePacketSink::failing_always();

        let report = run_replay_with_source_and_sink(
            &scenario,
            &mut MutatingHandler,
            &mut source,
            &mut sink,
        );

        assert_eq!(report.sink_errors, 2);
        assert_eq!(report.fail_open, 0);
        assert_eq!(report.egress_violations, 1);
        assert!(!report.expectations_met(&scenario));
    }

    struct ForwardWithWrite;

    impl ReplayHandler for ForwardWithWrite {
        fn handle(
            &mut self,
            packet: &PacketRecord,
            context: &mut ReplayContext<'_>,
        ) -> ReplayDisposition {
            let _ = context.inject(packet);
            ReplayDisposition::Forwarded
        }
    }

    #[test]
    fn seeded_sink_records_are_not_counted_as_run_emissions() {
        let original = packet(6);
        let scenario = ReplayScenario::new(vec![original.clone()]);
        let mut source = FakePacketSource::new(vec![original.clone()]);
        let mut sink = FakePacketSink::new();
        sink.push(packet(99));

        let report = run_replay_with_source_and_sink(
            &scenario,
            &mut ForwardWithWrite,
            &mut source,
            &mut sink,
        );

        assert_eq!(report.emitted, 1);
        assert_eq!(report.emitted_packets, vec![original]);
        assert!(report.expectations_met(&scenario));
    }

    #[test]
    fn packet_limit_equal_to_scenario_length_allows_clean_shutdown() {
        let scenario = ReplayScenario::new(vec![packet(7)]).with_packet_limit(1);
        let report = run_replay(&scenario, &mut ForwardWithWrite);

        assert!(!report.packet_limit_reached);
        assert!(report.expectations_met(&scenario));
    }

    #[test]
    fn sink_failure_fail_opens_the_original() {
        let original = packet(2);
        let scenario = ReplayScenario::new(vec![original.clone()]);
        let mut source = FakePacketSource::new(vec![original.clone()]);
        let mut sink = FakePacketSink::failing_after(0);

        let report = run_replay_with_source_and_sink(
            &scenario,
            &mut MutatingHandler,
            &mut source,
            &mut sink,
        );

        assert_eq!(report.sink_errors, 1);
        assert_eq!(report.fail_open, 1);
        assert_eq!(report.forwarded, 1);
        assert_eq!(report.emitted_packets, vec![original]);
        assert!(!report.expectations_met(&scenario));
    }
}
