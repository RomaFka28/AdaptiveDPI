//! Deterministic replay tests for the pure core ports.
//!
//! The runner below is the harness Task 8 reuses: packets come from
//! `tests/fixtures/generate.rs`, time comes from `FakeClock` and nothing here
//! opens a socket, starts a thread, sleeps or loads a driver.
//!
//! `StandInPipeline` is a local stand-in for the Task 8 pipeline. It classifies
//! packets by the synthetic `Host: `/`SNI:` marker the fixtures embed, because
//! real SNI and Host extraction belongs to Task 5. Everything the harness itself
//! guarantees - ordering, counting, fail-open, determinism - is independent of
//! that stand-in.

#[path = "../fixtures/generate.rs"]
mod generate;
mod scenario;

use std::collections::BTreeMap;
use std::time::Duration;

use adpi_core::testing::{
    FakeClock, FakeMetrics, FakePacketSink, FakePacketSource, ReplayContext, ReplayDisposition,
    ReplayHandler,
};
use adpi_core::{Clock, Metrics, PacketSource};
use adpi_model::PacketRecord;

use scenario::ReplayScenario;

/// Fake-clock advance applied before every packet.
///
/// A fixed tick keeps handlers that read time deterministic: the same scenario
/// always observes the same timestamps without any real sleep.
const REPLAY_TICK: Duration = Duration::from_millis(1);

/// Observed outcome of one replay run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayReport {
    /// Packets delivered by the source before it shut down.
    pub processed: usize,
    /// Packets the handler reported as forwarded unchanged.
    pub forwarded: usize,
    /// Packets the handler reported as reinjected.
    pub injected: usize,
    /// Packets the handler reported as dropped.
    pub dropped: usize,
    /// Source failures observed before the source shut down.
    pub source_errors: usize,
    /// Packets actually written to the sink, in injection order.
    pub injected_packets: Vec<PacketRecord>,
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
    /// scenario packet replayed and no capture failure. Otherwise a source that
    /// shut down early produces perfect-looking zero counters, which is exactly
    /// the silent truncation this gate exists to catch.
    ///
    /// On top of completeness the injected counter must equal both the
    /// expectation and the number of packets in the sink, so a handler that
    /// claims an injection without writing to the sink fails here instead of
    /// passing silently.
    #[must_use]
    pub fn expectations_met(&self, scenario: &ReplayScenario) -> bool {
        self.processed == scenario.len()
            && self.source_errors == 0
            && self.injected == scenario.expected_injections
            && self.dropped == scenario.expected_drops
            && self.injected == self.injected_packets.len()
    }
}

/// Replays `scenario` through `handler` and returns the observed counters.
///
/// The handler sees the fakes through `ReplayContext`, so only packets the
/// handler explicitly reinjects reach the sink. A source error stops the run and
/// is counted instead of being turned into a drop: capture failures fail open.
pub fn run_replay(scenario: &ReplayScenario, handler: &mut dyn ReplayHandler) -> ReplayReport {
    run_replay_with_source(
        scenario,
        handler,
        &mut FakePacketSource::new(scenario.packets.iter().cloned()),
    )
}

/// Replays `scenario` through `handler` using an explicit packet source.
///
/// The runner owns the clock, the metrics and the sink but not the source, so a
/// test can supply one that fails, stalls or shuts down early. The declared
/// scenario size is recorded as `replay.scenario_packets` next to the observed
/// `replay.packets`, so a truncated run is visible in metrics as well as in
/// `ReplayReport::expectations_met`.
pub fn run_replay_with_source<S: PacketSource>(
    scenario: &ReplayScenario,
    handler: &mut dyn ReplayHandler,
    source: &mut S,
) -> ReplayReport {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut sink = FakePacketSink::new();
    metrics.increment("replay.scenario_packets", scenario.len() as u64);
    let started = clock.now();
    let mut report = ReplayReport::default();

    loop {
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

        let mut context = ReplayContext::new(&clock, &metrics, &mut sink);
        match handler.handle(&packet, &mut context) {
            ReplayDisposition::Forwarded => report.forwarded += 1,
            ReplayDisposition::Injected => report.injected += 1,
            ReplayDisposition::Dropped => report.dropped += 1,
        }
    }

    report.injected_packets = sink.into_sent();
    report.metrics = metrics.counters();
    report.observations = metrics.observations();
    report.elapsed = clock.now() - started;
    report
}

/// Handler that treats the allowlist as configuration and mutates matches.
struct StandInPipeline {
    allowed: Vec<&'static str>,
}

impl StandInPipeline {
    fn new(allowed: &[&'static str]) -> Self {
        Self {
            allowed: allowed.to_vec(),
        }
    }
}

impl ReplayHandler for StandInPipeline {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let Some(payload) = tcp_payload(&packet.bytes) else {
            return ReplayDisposition::Forwarded;
        };
        let Some(host) = classified_host(payload) else {
            return ReplayDisposition::Forwarded;
        };
        if !self.allowed.contains(&host) {
            return ReplayDisposition::Forwarded;
        }

        let at = find(&packet.bytes, host.as_bytes()).expect("the host token is in the packet");
        let mut mutated = packet.clone();
        mutated.bytes[at] = b'x';
        assert_ne!(mutated.bytes, packet.bytes, "mutation must change bytes");

        context.metrics().increment("stand_in.injections", 1);
        context
            .metrics()
            .observe("stand_in.handle_latency", Duration::from_micros(5));
        context.inject(&mutated);
        ReplayDisposition::Injected
    }
}

/// Handler that drops everything; only used to prove the drop counter is wired.
struct DropAll;

impl ReplayHandler for DropAll {
    fn handle(
        &mut self,
        _packet: &PacketRecord,
        _context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        ReplayDisposition::Dropped
    }
}

#[test]
fn unknown_domain_passes_without_mutation() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::UNKNOWN_HOST, 1)]);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 1);
    assert_eq!(report.forwarded, 1);
    assert_eq!(report.injected, 0);
    assert_eq!(report.dropped, 0);
    assert!(report.injected_packets.is_empty());
    assert!(!report.metrics.contains_key("stand_in.injections"));
    assert_eq!(report.metrics.get("replay.packets"), Some(&1));
    assert!(report.expectations_met(&scenario));
}

#[test]
fn malformed_packets_are_forwarded_not_dropped() {
    let packets = vec![
        generate::truncated_tcp(),
        generate::ipv6_tcp(),
        generate::not_ip(),
    ];
    for packet in &packets {
        assert!(
            tcp_payload(&packet.bytes).is_none(),
            "fixture must be unparseable for the stand-in classifier"
        );
    }

    let scenario = ReplayScenario::new(packets);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 3);
    assert_eq!(report.forwarded, 3);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.injected, 0);
    assert_eq!(report.source_errors, 0);
    assert!(report.injected_packets.is_empty());
    assert!(report.expectations_met(&scenario));
}

#[test]
fn known_domain_is_mutated_and_injected() {
    let original = generate::http_get(generate::ALLOWED_HOST, 7);
    let scenario = ReplayScenario::new(vec![original.clone()])
        .expecting(/* injections */ 1, /* drops */ 0);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 1);
    assert_eq!(report.injected, 1);
    assert_eq!(report.forwarded, 0);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.injected_packets.len(), 1);

    let injected = &report.injected_packets[0];
    assert_ne!(injected.bytes, original.bytes);
    assert_eq!(injected.bytes.len(), original.bytes.len());
    assert_eq!(injected.addr, original.addr);

    assert_eq!(report.metrics.get("stand_in.injections"), Some(&1));
    assert_eq!(
        report.observations,
        vec![(
            "stand_in.handle_latency".to_owned(),
            Duration::from_micros(5)
        )]
    );
    assert!(report.expectations_met(&scenario));
}

#[test]
fn duplicate_packets_are_replayed_without_drops() {
    let request = generate::http_get(generate::ALLOWED_HOST, 11);
    let scenario =
        ReplayScenario::new(vec![request.clone(), request]).expecting(/* injections */ 2, 0);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 2);
    assert_eq!(report.injected, 2);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.injected_packets.len(), 2);
    assert_eq!(report.injected_packets[0], report.injected_packets[1]);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn identical_scenarios_produce_identical_reports() {
    let scenario = ReplayScenario::new(vec![
        generate::http_get(generate::ALLOWED_HOST, 21),
        generate::http_get(generate::UNKNOWN_HOST, 22),
        generate::tls_client_hello(generate::ALLOWED_HOST, 23),
        generate::not_ip(),
    ])
    .expecting(2, 0);

    let first = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );
    let second = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(first, second);
    assert_eq!(first.elapsed, REPLAY_TICK * 4);
    assert!(first.expectations_met(&scenario));
}

#[test]
fn out_of_order_packets_keep_capture_order() {
    let packets = vec![
        generate::http_get(generate::ALLOWED_HOST, 3_000),
        generate::http_get(generate::ALLOWED_HOST, 1_000),
        generate::http_get(generate::ALLOWED_HOST, 2_000),
    ];
    let scenario = ReplayScenario::new(packets).expecting(/* injections */ 3, 0);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 3);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.injected, 3);
    let sequence: Vec<u32> = report.injected_packets.iter().map(tcp_sequence).collect();
    assert_eq!(sequence, vec![3_000, 1_000, 2_000]);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn segmented_client_hello_is_forwarded_without_reassembly() {
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = generate::tcp_segments(&payload, generate::HTTPS_PORT, 5_000, 8);
    assert!(segments.len() > 1, "fixture must split the ClientHello");

    let count = segments.len();
    let scenario = ReplayScenario::new(segments);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, count);
    assert_eq!(report.forwarded, count);
    assert_eq!(report.injected, 0);
    assert_eq!(report.dropped, 0);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn explicit_policy_drop_is_counted() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::ALLOWED_HOST, 31)])
        .expecting(/* injections */ 0, /* drops */ 1);
    let report = run_replay(&scenario, &mut DropAll);

    assert_eq!(report.processed, 1);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.injected, 0);
    assert_eq!(report.forwarded, 0);
    assert!(report.injected_packets.is_empty());
    assert!(report.expectations_met(&scenario));
}

#[test]
fn fake_source_reports_configured_failure_then_shuts_down() {
    let mut source =
        FakePacketSource::failing_after(vec![generate::http_get(generate::UNKNOWN_HOST, 1)], 1);

    assert!(source.recv().expect("first packet is delivered").is_some());
    assert!(
        source.recv().is_err(),
        "second call must report the failure"
    );
    assert_eq!(
        source.recv().ok(),
        Some(None),
        "after the failure the source shuts down"
    );
    assert_eq!(source.received(), 1);
    assert_eq!(source.remaining(), 0);
}

#[test]
fn incomplete_run_cannot_meet_expectations() {
    let scenario = ReplayScenario::new(vec![
        generate::http_get(generate::UNKNOWN_HOST, 41),
        generate::http_get(generate::UNKNOWN_HOST, 42),
    ]);
    // The source shuts down cleanly after one packet, so the counters look
    // perfect while half of the scenario was never replayed.
    let mut source = FakePacketSource::new(vec![scenario.packets[0].clone()]);

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 1);
    assert_eq!(report.source_errors, 0);
    assert_eq!(report.injected, 0);
    assert_eq!(report.dropped, 0);
    assert!(
        !report.expectations_met(&scenario),
        "a run that skipped a packet must not pass the gate"
    );
}

#[test]
fn source_failure_stops_the_run_and_fails_the_gate() {
    let packets = vec![
        generate::http_get(generate::UNKNOWN_HOST, 51),
        generate::http_get(generate::UNKNOWN_HOST, 52),
    ];
    let scenario = ReplayScenario::new(packets.clone());
    let mut source = FakePacketSource::failing_after(packets, 1);

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 1, "capture failure must stop the run");
    assert_eq!(report.source_errors, 1);
    assert_eq!(report.dropped, 0, "a source error is not a drop");
    assert_eq!(report.injected, 0);
    assert_eq!(report.forwarded, 1);
    assert_eq!(report.metrics.get("replay.scenario_packets"), Some(&2));
    assert_eq!(report.metrics.get("replay.packets"), Some(&1));
    assert!(report.injected_packets.is_empty());
    assert_eq!(
        source.remaining(),
        1,
        "the packet after the failure must never be delivered"
    );
    assert!(
        !report.expectations_met(&scenario),
        "a failed run must not pass the gate"
    );
}

/// Returns the TCP payload of a complete IPv4 TCP packet.
///
/// The fixture generator owns the layout, so this only rejects bytes a real
/// parser would refuse: wrong version, short or truncated header, non-TCP.
fn tcp_payload(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 20 || bytes[0] >> 4 != 4 {
        return None;
    }
    let ip_header_len = usize::from(bytes[0] & 0x0f) * 4;
    if ip_header_len < 20 || bytes.len() < ip_header_len {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < ip_header_len || total_len > bytes.len() || bytes[9] != 6 {
        return None;
    }
    if ip_header_len + 20 > total_len {
        return None;
    }
    let tcp_header_len = usize::from(bytes[ip_header_len + 12] >> 4) * 4;
    if tcp_header_len < 20 || ip_header_len + tcp_header_len > total_len {
        return None;
    }
    Some(&bytes[ip_header_len + tcp_header_len..total_len])
}

/// Extracts the synthetic Host or SNI marker embedded by the fixtures.
fn classified_host(payload: &[u8]) -> Option<&str> {
    [b"Host: ".as_slice(), b"SNI:".as_slice()]
        .iter()
        .find_map(|marker| token_after(payload, marker))
}

/// Returns the UTF-8 token between `marker` and the next CRLF.
fn token_after<'a>(payload: &'a [u8], marker: &[u8]) -> Option<&'a str> {
    let start = find(payload, marker)? + marker.len();
    let rest = &payload[start..];
    let end = rest.windows(2).position(|window| window == b"\r\n")?;
    std::str::from_utf8(&rest[..end]).ok()
}

/// Returns the offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reads the TCP sequence number of a generated fixture packet.
fn tcp_sequence(packet: &PacketRecord) -> u32 {
    u32::from_be_bytes([
        packet.bytes[24],
        packet.bytes[25],
        packet.bytes[26],
        packet.bytes[27],
    ])
}
