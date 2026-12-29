//! Deterministic replay tests for the pure core ports.
//!
//! The reusable runner, scenario and report live in adpi_core::testing, so
//! Task 8 can drive the same egress contract from the library instead of
//! copying a test target. This file keeps only what belongs to fixtures: the
//! synthetic packets, a stand-in classifier and the scenarios under test.
//!
//! StandInPipeline is a local stand-in for the Task 8 pipeline: it applies the
//! allowlist decision and mutates matches, but it classifies with the production
//! parsers (`adpi_packet::extract_http_host` and `adpi_packet::extract_sni`,
//! Task 5) rather than a test copy. `client_hello_host` below is a separate,
//! deliberately small fixture validator, not the classifier. Everything the
//! harness itself guarantees - ordering, egress, counting, fail-open,
//! determinism - is independent of the pipeline stand-in.

// The fixture module is shared by several test targets; not every target uses
// every generator (for example, only the pipeline target needs the UDP packet).
#[allow(dead_code)]
#[path = "../fixtures/generate.rs"]
mod generate;

use std::cell::RefCell;
use std::convert::Infallible;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_FAIL_OPEN, METRIC_FAIL_OPEN_REASSEMBLED,
    METRIC_INJECTED, METRIC_REASSEMBLY_ABANDONED, REASON_STRATEGY_APPLIED,
    REASON_STRATEGY_APPLIED_REASSEMBLED, REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED_PREFIX,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{
    run_replay, run_replay_with_source, run_replay_with_source_and_sink, FakeClock, FakeMetrics,
    FakePacketSink, FakePacketSource, ReplayContext, ReplayDisposition, ReplayHandler,
    ReplayScenario, REPLAY_TICK,
};
use adpi_core::{Controller, PacketSource, ADAPTER_FAIL_OPEN_METRIC};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketRecord, StrategyId};
use adpi_strategies::Strategy;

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

    /// Forwards the captured record unchanged, as a real pipeline must.
    ///
    /// A failed sink write is left to the runner, which fail-opens the original
    /// packet after observing the sink error.
    fn forward(packet: &PacketRecord, context: &mut ReplayContext<'_>) -> ReplayDisposition {
        let _ = context.inject(packet);
        ReplayDisposition::Forwarded
    }
}

impl ReplayHandler for StandInPipeline {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let Some(payload) = tcp_payload(&packet.bytes) else {
            return Self::forward(packet, context);
        };
        let Some(host) = classified_host(payload) else {
            return Self::forward(packet, context);
        };
        if !self.allowed.contains(&host) {
            return Self::forward(packet, context);
        }

        let at = find(&packet.bytes, host.as_bytes()).expect("the host token is in the packet");
        let mut mutated = packet.clone();
        mutated.bytes_mut()[at] = b'x';
        assert_ne!(mutated.bytes, packet.bytes, "mutation must change bytes");

        context.metrics().increment("stand_in.injections", 1);
        context
            .metrics()
            .observe("stand_in.handle_latency", Duration::from_micros(5));
        match context.inject(&mutated) {
            Ok(()) => ReplayDisposition::Injected,
            Err(_) => ReplayDisposition::Forwarded,
        }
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

/// Handler that claims a forward but writes nothing: the egress gate must fail.
struct ForwardWithoutEgress;

impl ReplayHandler for ForwardWithoutEgress {
    fn handle(
        &mut self,
        _packet: &PacketRecord,
        _context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        ReplayDisposition::Forwarded
    }
}

/// Handler that claims a forward but emits changed bytes.
struct ForwardWithMutation;

impl ReplayHandler for ForwardWithMutation {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let mut mutated = packet.clone();
        mutated.bytes_mut()[0] ^= 0xff;
        context
            .inject(&mutated)
            .expect("the clean sink accepts the write");
        ReplayDisposition::Forwarded
    }
}

/// Handler that claims an injection but writes nothing.
struct InjectedWithoutEgress;

impl ReplayHandler for InjectedWithoutEgress {
    fn handle(
        &mut self,
        _packet: &PacketRecord,
        _context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        ReplayDisposition::Injected
    }
}

/// Handler that splits one input into two injected outputs.
struct SplitEmission;

impl ReplayHandler for SplitEmission {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let mut first = packet.clone();
        let last = first.bytes.len() - 1;
        first.bytes_mut()[last] ^= 0x01;
        let mut second = packet.clone();
        second.bytes_mut()[last] ^= 0x02;
        context
            .inject(&first)
            .expect("the clean sink accepts the first output");
        context
            .inject(&second)
            .expect("the clean sink accepts the second output");
        ReplayDisposition::Injected
    }
}

/// Handler that claims a drop but still writes to the sink.
struct DroppedWithEgress;

impl ReplayHandler for DroppedWithEgress {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let mut mutated = packet.clone();
        mutated.bytes_mut()[0] ^= 0xff;
        context
            .inject(&mutated)
            .expect("the clean sink accepts the write");
        ReplayDisposition::Dropped
    }
}

/// Handler that injects a mutation and reports the sink error instead of a
/// successful injection, so the runner has to fail open the original.
struct InjectOrForward;

impl ReplayHandler for InjectOrForward {
    fn handle(
        &mut self,
        packet: &PacketRecord,
        context: &mut ReplayContext<'_>,
    ) -> ReplayDisposition {
        let mut mutated = packet.clone();
        mutated.bytes_mut()[0] ^= 0xff;
        match context.inject(&mutated) {
            Ok(()) => ReplayDisposition::Injected,
            Err(_) => ReplayDisposition::Forwarded,
        }
    }
}

/// Source that never shuts down, used to prove the packet limit bounds a run.
struct PerpetualSource {
    packet: PacketRecord,
}

impl PacketSource for PerpetualSource {
    type Error = Infallible;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        Ok(Some(self.packet.clone()))
    }
}

struct MeasurementController {
    strategy: StrategyId,
    allowed: DomainName,
    events: RefCell<Vec<AuditEvent>>,
}

impl Controller for MeasurementController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain == Some(&self.allowed) {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScenarioMeasurement {
    input_packets: u64,
    input_handshake_flows: u64,
    input_handshake_packets: u64,
    reassembled_flows: u64,
    transformed_flows: u64,
    reassembled_tail_transformed_flows: u64,
    direct_unsupported_flows: u64,
    abandonment_count: u64,
    injected: u64,
    fail_open_reassembled: u64,
    fail_open: u64,
    adapter_fail_open: u64,
}

impl ScenarioMeasurement {
    fn add(&mut self, other: &Self) {
        self.input_packets += other.input_packets;
        self.input_handshake_flows += other.input_handshake_flows;
        self.input_handshake_packets += other.input_handshake_packets;
        self.reassembled_flows += other.reassembled_flows;
        self.transformed_flows += other.transformed_flows;
        self.reassembled_tail_transformed_flows += other.reassembled_tail_transformed_flows;
        self.direct_unsupported_flows += other.direct_unsupported_flows;
        self.abandonment_count += other.abandonment_count;
        self.injected += other.injected;
        self.fail_open_reassembled += other.fail_open_reassembled;
        self.fail_open += other.fail_open;
        self.adapter_fail_open += other.adapter_fail_open;
    }
}

fn measure_real_pipeline(
    name: &str,
    packets: &[PacketRecord],
    strategy: Strategy,
    handshake_flows: u64,
    handshake_packets: u64,
) -> ScenarioMeasurement {
    let metrics = FakeMetrics::new();
    let controller = MeasurementController {
        strategy: strategy.id.clone(),
        allowed: DomainName::parse(generate::ALLOWED_HOST).unwrap(),
        events: RefCell::new(Vec::new()),
    };
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets.iter().cloned()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    loop {
        match pipeline.run_next().expect("real pipeline replay packet") {
            PipelineStep::Shutdown => break,
            PipelineStep::Forwarded(_)
            | PipelineStep::Injected(_)
            | PipelineStep::Held
            | PipelineStep::Dropped => {}
        }
    }

    let events = pipeline.controller().events.borrow();
    let tail_transformed = events
        .iter()
        .filter(|event| event.reason.as_deref() == Some(REASON_STRATEGY_APPLIED_REASSEMBLED))
        .count() as u64;
    let direct_unsupported = events
        .iter()
        .filter(|event| {
            matches!(
                event.reason.as_deref(),
                Some(
                    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED
                        | REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED_PREFIX
                )
            )
        })
        .count() as u64;
    let transformed = events
        .iter()
        .filter(|event| {
            matches!(
                event.reason.as_deref(),
                Some(REASON_STRATEGY_APPLIED | REASON_STRATEGY_APPLIED_REASSEMBLED)
            )
        })
        .count() as u64;
    let measurement = ScenarioMeasurement {
        input_packets: packets.len() as u64,
        input_handshake_flows: handshake_flows,
        input_handshake_packets: handshake_packets,
        reassembled_flows: tail_transformed + direct_unsupported,
        transformed_flows: transformed,
        reassembled_tail_transformed_flows: tail_transformed,
        direct_unsupported_flows: direct_unsupported,
        abandonment_count: metrics.counter(METRIC_REASSEMBLY_ABANDONED),
        injected: metrics.counter(METRIC_INJECTED),
        fail_open_reassembled: metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED),
        fail_open: metrics.counter(METRIC_FAIL_OPEN),
        adapter_fail_open: metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
    };
    println!(
        "{name}: input_packets={} input_handshake_flows={} input_handshake_packets={} reassembled_flows={} transformed_flows={} reassembled_tail_transformed_flows={} direct_unsupported_flows={} abandonment_count={} pipeline.injected={} pipeline.fail_open.reassembled={} pipeline.fail_open={} adapter.fail_open={}",
        measurement.input_packets,
        measurement.input_handshake_flows,
        measurement.input_handshake_packets,
        measurement.reassembled_flows,
        measurement.transformed_flows,
        measurement.reassembled_tail_transformed_flows,
        measurement.direct_unsupported_flows,
        measurement.abandonment_count,
        measurement.injected,
        measurement.fail_open_reassembled,
        measurement.fail_open,
        measurement.adapter_fail_open
    );
    measurement
}

#[test]
fn unknown_domain_passes_without_mutation() {
    let original = generate::http_get(generate::UNKNOWN_HOST, 1);
    let scenario = ReplayScenario::new(vec![original.clone()]);
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 1);
    assert_eq!(report.forwarded, 1);
    assert_eq!(report.injected, 0);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.emitted, 1);
    assert_eq!(report.emitted_packets, vec![original]);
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

    let scenario = ReplayScenario::new(packets.clone());
    let report = run_replay(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
    );

    assert_eq!(report.processed, 3);
    assert_eq!(report.forwarded, 3);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.injected, 0);
    assert_eq!(report.source_errors, 0);
    assert_eq!(report.emitted, 3);
    assert_eq!(report.emitted_packets, packets);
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
    assert_eq!(report.emitted, 1);
    assert_eq!(report.emitted_packets.len(), 1);

    let injected = &report.emitted_packets[0];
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
    assert_eq!(report.emitted, 2);
    assert_eq!(report.emitted_packets.len(), 2);
    assert_eq!(report.emitted_packets[0], report.emitted_packets[1]);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn identical_scenarios_produce_identical_reports() {
    let scenario = ReplayScenario::new(vec![
        generate::http_get(generate::ALLOWED_HOST, 21),
        generate::http_get(generate::UNKNOWN_HOST, 22),
        generate::tls_client_hello(generate::ALLOWED_HOST, 23),
        generate::tls_client_hello(generate::UNKNOWN_HOST, 24),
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
    assert_eq!(first.elapsed, REPLAY_TICK * 5);
    assert_eq!(first.forwarded, 3);
    assert_eq!(first.injected, 2);
    assert_eq!(first.emitted, 5);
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
    let sequence: Vec<u32> = report.emitted_packets.iter().map(tcp_sequence).collect();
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
    assert_eq!(report.emitted, count);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn real_pipeline_replay_measurement() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 0, 0x02, b"");
    let split = || Strategy::tcp_split(StrategyId::new("split"), 5).unwrap();
    let segmented_split = || Strategy::tcp_split(StrategyId::new("split"), 55).unwrap();
    let mut measurements = Vec::new();

    let mut full = vec![syn.clone()];
    full.push(generate::tls_client_hello(generate::ALLOWED_HOST, 1));
    let full_packets = full.len() as u64;
    measurements.push(measure_real_pipeline(
        "full_tls_allowed",
        &full,
        split(),
        1,
        full_packets,
    ));

    let contiguous = generate::tcp_segments(&hello, generate::HTTPS_PORT, 1, 25);
    let mut contiguous_packets = vec![syn.clone()];
    contiguous_packets.extend(contiguous);
    let contiguous_count = contiguous_packets.len() as u64;
    measurements.push(measure_real_pipeline(
        "contiguous_segmented_tls_allowed",
        &contiguous_packets,
        segmented_split(),
        1,
        contiguous_count,
    ));

    let parts = generate::tcp_segments(&hello, generate::HTTPS_PORT, 1, 20);
    let mut out_of_order = vec![syn.clone(), parts[0].clone(), parts[2].clone()];
    out_of_order.push(parts[1].clone());
    out_of_order.push(parts[3].clone());
    let out_of_order_count = out_of_order.len() as u64;
    measurements.push(measure_real_pipeline(
        "out_of_order_segmented_tls_allowed",
        &out_of_order,
        segmented_split(),
        1,
        out_of_order_count,
    ));

    let duplicate_parts = generate::tcp_segments(&hello, generate::HTTPS_PORT, 1, 25);
    let mut duplicate = vec![
        syn.clone(),
        duplicate_parts[0].clone(),
        duplicate_parts[0].clone(),
    ];
    duplicate.extend(duplicate_parts[1..].iter().cloned());
    let duplicate_count = duplicate.len() as u64;
    measurements.push(measure_real_pipeline(
        "duplicate_segmented_tls_allowed",
        &duplicate,
        segmented_split(),
        1,
        duplicate_count,
    ));

    let overlap = vec![
        syn.clone(),
        generate::tcp_packet(generate::HTTPS_PORT, 1, 0x18, &hello[..20]),
        generate::tcp_packet(generate::HTTPS_PORT, 16, 0x18, &hello[15..40]),
        generate::tcp_packet(generate::HTTPS_PORT, 41, 0x18, &hello[40..]),
    ];
    let overlap_count = overlap.len() as u64;
    measurements.push(measure_real_pipeline(
        "overlapping_segmented_tls_allowed",
        &overlap,
        segmented_split(),
        1,
        overlap_count,
    ));

    let truncated = generate::tcp_segments(&hello[..hello.len() - 1], generate::HTTPS_PORT, 1, 25);
    let mut truncated_packets = vec![syn.clone()];
    truncated_packets.extend(truncated);
    let truncated_count = truncated_packets.len() as u64;
    measurements.push(measure_real_pipeline(
        "truncated_segmented_tls_allowed",
        &truncated_packets,
        segmented_split(),
        1,
        truncated_count,
    ));

    let mut trailing_payload = hello.clone();
    trailing_payload.extend_from_slice(&[0x17, 0x03, 0x03, 0, 0]);
    let trailing =
        generate::tcp_segments(&trailing_payload, generate::HTTPS_PORT, 1, hello.len() - 1);
    let mut trailing_packets = vec![syn.clone()];
    trailing_packets.extend(trailing);
    let trailing_count = trailing_packets.len() as u64;
    measurements.push(measure_real_pipeline(
        "trailing_record_segmented_tls_allowed",
        &trailing_packets,
        segmented_split(),
        1,
        trailing_count,
    ));

    let mut unsupported_packets = vec![syn.clone()];
    unsupported_packets.extend(generate::tcp_segments(&hello, generate::HTTPS_PORT, 1, 25));
    let unsupported_count = unsupported_packets.len() as u64;
    measurements.push(measure_real_pipeline(
        "unsupported_strategy_segmented_tls_allowed",
        &unsupported_packets,
        Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap(),
        1,
        unsupported_count,
    ));

    let mut unknown = vec![syn.clone()];
    unknown.push(generate::tls_client_hello(generate::UNKNOWN_HOST, 1));
    let unknown_count = unknown.len() as u64;
    measurements.push(measure_real_pipeline(
        "unknown_tls_direct",
        &unknown,
        split(),
        1,
        unknown_count,
    ));

    measurements.push(measure_real_pipeline(
        "malformed_control",
        &[generate::not_ip()],
        split(),
        0,
        0,
    ));
    measurements.push(measure_real_pipeline(
        "udp_control",
        &[generate::udp_dns()],
        split(),
        0,
        0,
    ));

    assert_eq!(measurements[1].reassembled_tail_transformed_flows, 1);
    assert_eq!(measurements[5].abandonment_count, 1);
    // The trailing-record flow is reassembled with its tail, so its first
    // record is transformed and it does not fail open any more.
    assert_eq!(measurements[6].reassembled_flows, 1);
    assert_eq!(measurements[6].reassembled_tail_transformed_flows, 1);
    assert_eq!(measurements[6].fail_open_reassembled, 0);
    let total = measurements
        .iter()
        .fold(ScenarioMeasurement::default(), |mut total, item| {
            total.add(item);
            total
        });
    assert_eq!(total.input_packets, 35);
    assert_eq!(total.input_handshake_flows, 9);
    assert_eq!(total.input_handshake_packets, 33);
    // Hold-and-rewrite releases contiguous, duplicate, trailing-record and
    // tls_record_split scenarios; out-of-order and overlapping flows still fail
    // open. A trailing record (early data in the completing segment) is kept as
    // part of the reassembly: the first record is transformed and the tail is
    // released unchanged, instead of failing the whole flow open.
    assert_eq!(total.reassembled_flows, 4);
    assert_eq!(total.transformed_flows, 5);
    assert_eq!(total.reassembled_tail_transformed_flows, 4);
    assert_eq!(total.direct_unsupported_flows, 0);
    assert_eq!(total.abandonment_count, 1);
    assert_eq!(total.injected, 5);
    assert_eq!(total.fail_open_reassembled, 2);
    assert_eq!(total.fail_open, 2);
    assert_eq!(total.adapter_fail_open, 2);

    println!(
        "total: input_packets={} input_handshake_flows={} input_handshake_packets={} reassembled_flows={} transformed_flows={} reassembled_tail_transformed_flows={} direct_unsupported_flows={} abandonment_count={} pipeline.injected={} pipeline.fail_open.reassembled={} pipeline.fail_open={} adapter.fail_open={}",
        total.input_packets,
        total.input_handshake_flows,
        total.input_handshake_packets,
        total.reassembled_flows,
        total.transformed_flows,
        total.reassembled_tail_transformed_flows,
        total.direct_unsupported_flows,
        total.abandonment_count,
        total.injected,
        total.fail_open_reassembled,
        total.fail_open,
        total.adapter_fail_open
    );
    println!(
        "ratios: inert_handshake_rate={}/{} tail_transform_rate={}/{} abandonment_rate={}/{} transform_rate={}/{}",
        total.direct_unsupported_flows,
        total.reassembled_flows,
        total.reassembled_tail_transformed_flows,
        total.reassembled_flows,
        total.abandonment_count,
        total.input_handshake_flows,
        total.transformed_flows,
        total.input_handshake_flows
    );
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
    assert_eq!(report.emitted, 0);
    assert!(report.emitted_packets.is_empty());
    assert!(report.expectations_met(&scenario));
}

#[test]
fn forwarded_handler_without_egress_fails_the_gate() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::UNKNOWN_HOST, 61)]);
    let report = run_replay(&scenario, &mut ForwardWithoutEgress);

    assert_eq!(report.processed, 1);
    assert_eq!(
        report.forwarded, 0,
        "a forward without a write is not a forward"
    );
    assert_eq!(report.egress_violations, 1);
    assert_eq!(report.emitted, 0);
    assert!(report.emitted_packets.is_empty());
    assert!(!report.expectations_met(&scenario));
}

#[test]
fn forwarded_handler_must_emit_the_original_bytes() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::UNKNOWN_HOST, 62)]);
    let report = run_replay(&scenario, &mut ForwardWithMutation);

    assert_eq!(report.forwarded, 0, "changed bytes are not a forward");
    assert_eq!(report.egress_violations, 1);
    assert_eq!(report.emitted, 1);
    assert!(!report.expectations_met(&scenario));
}

#[test]
fn injected_handler_without_egress_fails_the_gate() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::ALLOWED_HOST, 63)]);
    let report = run_replay(&scenario, &mut InjectedWithoutEgress);

    assert_eq!(report.injected, 0, "an injection must reach the sink");
    assert_eq!(report.egress_violations, 1);
    assert_eq!(report.emitted, 0);
    assert!(!report.expectations_met(&scenario));
}

#[test]
fn one_input_can_emit_multiple_injected_outputs() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::ALLOWED_HOST, 64)])
        .expecting(/* injections */ 2, /* drops */ 0);
    let report = run_replay(&scenario, &mut SplitEmission);

    assert_eq!(report.processed, 1);
    assert_eq!(report.injected, 2, "both sink writes must be counted");
    assert_eq!(report.forwarded, 0);
    assert_eq!(report.emitted, 2);
    assert_eq!(report.emitted_packets.len(), 2);
    assert_ne!(report.emitted_packets[0], report.emitted_packets[1]);
    assert!(report.expectations_met(&scenario));
}

#[test]
fn dropped_handler_that_emits_fails_the_gate() {
    let scenario = ReplayScenario::new(vec![generate::http_get(generate::ALLOWED_HOST, 65)]);
    let report = run_replay(&scenario, &mut DroppedWithEgress);

    assert_eq!(report.dropped, 0, "a drop must not write to the sink");
    assert_eq!(report.egress_violations, 1);
    assert_eq!(report.emitted, 1);
    assert!(!report.expectations_met(&scenario));
}

#[test]
fn partial_delivery_only_falls_back_after_synthetic_output() {
    struct TwoWrites {
        synthetic: bool,
    }

    impl ReplayHandler for TwoWrites {
        fn handle(
            &mut self,
            packet: &PacketRecord,
            context: &mut ReplayContext<'_>,
        ) -> ReplayDisposition {
            let mut first = packet.clone();
            first.bytes_mut()[0] ^= 0xff;
            first.addr = packet.addr.with_impostor(self.synthetic);
            context.inject(&first).unwrap();
            let _ = context.inject(packet);
            ReplayDisposition::Injected
        }
    }

    let inputs: Vec<_> = (1..=3)
        .map(|seq| generate::http_get(generate::ALLOWED_HOST, seq))
        .collect();
    let scenario = ReplayScenario::new(inputs.clone());
    for synthetic in [false, true] {
        let mut source = FakePacketSource::new(inputs.clone());
        let mut sink = FakePacketSink::failing_after(3);
        let report = run_replay_with_source_and_sink(
            &scenario,
            &mut TwoWrites { synthetic },
            &mut source,
            &mut sink,
        );
        let mut expected = Vec::new();
        for packet in &inputs {
            let mut first = packet.clone();
            first.bytes_mut()[0] ^= 0xff;
            first.addr = packet.addr.with_impostor(synthetic);
            expected.extend([first, packet.clone()]);
        }
        // The fourth write is the original of the second capture.
        if !synthetic {
            expected.remove(3);
        }
        assert_eq!(report.processed, 3);
        assert_eq!(report.source_violations, 0);
        assert_eq!(report.sink_errors, 1);
        assert_eq!(report.fail_open, usize::from(synthetic));
        assert_eq!(report.forwarded, usize::from(synthetic));
        assert_eq!(report.injected, 5);
        assert_eq!(report.egress_violations, 0);
        assert_eq!(report.emitted, expected.len());
        assert_eq!(report.emitted_packets, expected);
        assert_eq!(sink.sent(), expected);
        assert!(!report.expectations_met(&scenario));
    }
}

#[test]
fn sink_failure_is_reported_and_fail_opens_the_original() {
    let original = generate::http_get(generate::ALLOWED_HOST, 66);
    let scenario = ReplayScenario::new(vec![original.clone()]);
    let mut source = FakePacketSource::new(vec![original.clone()]);
    let mut sink = FakePacketSink::failing_after(0);

    let report =
        run_replay_with_source_and_sink(&scenario, &mut InjectOrForward, &mut source, &mut sink);

    assert_eq!(report.processed, 1);
    assert_eq!(report.sink_errors, 1);
    assert_eq!(report.fail_open, 1);
    assert_eq!(report.forwarded, 1);
    assert_eq!(report.injected, 0);
    assert_eq!(report.emitted, 1);
    assert_eq!(report.emitted_packets, vec![original.clone()]);
    assert_eq!(sink.sent(), &[original]);
    assert_eq!(sink.error_count(), 1);
    assert!(
        !report.expectations_met(&scenario),
        "a sink failure is never a clean run"
    );
}

#[test]
fn perpetual_source_is_bounded_by_the_packet_limit() {
    let packet = generate::http_get(generate::UNKNOWN_HOST, 70);
    let scenario = ReplayScenario::new(vec![packet.clone()]).with_packet_limit(3);
    let mut source = PerpetualSource {
        packet: packet.clone(),
    };
    let mut sink = FakePacketSink::new();

    let report = run_replay_with_source_and_sink(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
        &mut sink,
    );

    assert_eq!(report.processed, 3);
    assert!(report.packet_limit_reached);
    assert_eq!(report.forwarded, 3);
    assert_eq!(report.emitted, 3);
    assert_eq!(report.metrics.get("replay.packet_limit_reached"), Some(&1));
    assert!(!report.expectations_met(&scenario));
}

#[test]
fn fake_source_reports_configured_failure_then_shuts_down() {
    let mut source =
        FakePacketSource::failing_after(vec![generate::http_get(generate::UNKNOWN_HOST, 1)], 1);

    assert!(source.failure_reachable());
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
fn failing_after_past_the_source_length_is_not_reachable() {
    let source =
        FakePacketSource::failing_after(vec![generate::http_get(generate::UNKNOWN_HOST, 2)], 5);
    assert!(
        !source.failure_reachable(),
        "a failure index past the queue can never fire; use failure_reachable to catch it"
    );

    let mut source = source;
    assert!(source.recv().expect("packet is delivered").is_some());
    assert_eq!(source.recv().expect("source shuts down cleanly"), None);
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
    assert_eq!(report.emitted, 1);
    assert!(
        !report.expectations_met(&scenario),
        "a run that skipped a packet must not pass the gate"
    );
}

#[test]
fn external_source_with_unexpected_packets_fails_the_gate() {
    let captured = generate::http_get(generate::UNKNOWN_HOST, 81);
    let reordered = generate::http_get(generate::UNKNOWN_HOST, 82);
    let unknown = generate::http_get(generate::UNKNOWN_HOST, 83);
    let scenario = ReplayScenario::new(vec![captured.clone(), reordered.clone()]);
    // The source delivers one replaced and one never-captured packet, so the
    // handler is exercised on traffic that was not in the scenario.
    let mut source = FakePacketSource::new(vec![reordered, unknown]);

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 2);
    assert_eq!(
        report.source_violations, 2,
        "both delivered packets differ from the scenario"
    );
    assert_eq!(report.metrics.get("replay.source_violations"), Some(&2));
    assert!(
        !report.expectations_met(&scenario),
        "a source that delivers different packets must not pass the gate"
    );
}

#[test]
fn external_source_with_duplicate_packet_fails_the_gate() {
    let captured = generate::http_get(generate::UNKNOWN_HOST, 84);
    let missing = generate::http_get(generate::UNKNOWN_HOST, 85);
    let scenario = ReplayScenario::new(vec![captured.clone(), missing]);
    // The second captured packet never arrives; the first one is replayed twice.
    let mut source = FakePacketSource::new(vec![captured.clone(), captured]);

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 2);
    assert_eq!(
        report.source_violations, 1,
        "only the second delivered packet differs from the scenario"
    );
    assert!(
        !report.expectations_met(&scenario),
        "a duplicated packet hides a missing one and must not pass the gate"
    );
}

#[test]
fn external_source_with_reordered_packets_fails_the_gate() {
    let captured = generate::http_get(generate::UNKNOWN_HOST, 86);
    let later = generate::http_get(generate::UNKNOWN_HOST, 87);
    let scenario = ReplayScenario::new(vec![captured, later.clone()]);
    // Same packets, wrong order: the scenario defines capture order.
    let mut source = FakePacketSource::new(vec![later, scenario.packets[0].clone()]);

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 2);
    assert_eq!(
        report.source_violations, 2,
        "capture order is part of the scenario"
    );
    assert!(
        !report.expectations_met(&scenario),
        "a source that reorders packets must not pass the gate"
    );
}

#[test]
fn external_source_matching_the_scenario_passes_the_gate() {
    let scenario = ReplayScenario::new(vec![
        generate::http_get(generate::UNKNOWN_HOST, 88),
        generate::http_get(generate::UNKNOWN_HOST, 89),
    ]);
    let mut source = FakePacketSource::new(scenario.packets.clone());

    let report = run_replay_with_source(
        &scenario,
        &mut StandInPipeline::new(&[generate::ALLOWED_HOST]),
        &mut source,
    );

    assert_eq!(report.processed, 2);
    assert_eq!(report.source_violations, 0);
    assert!(
        report.expectations_met(&scenario),
        "an identical source must still pass the gate"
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
    assert_eq!(report.emitted, 1);
    assert_eq!(report.metrics.get("replay.scenario_packets"), Some(&2));
    assert_eq!(report.metrics.get("replay.packets"), Some(&1));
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

#[test]
fn tls_client_hello_fixture_is_structurally_valid() {
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);

    assert_eq!(payload[0], 0x16, "handshake content type");
    assert_eq!(&payload[1..3], &[0x03, 0x01], "legacy record version");
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    assert_eq!(payload.len(), 5 + record_len, "record length is exact");

    assert_eq!(payload[5], 0x01, "ClientHello handshake type");
    let handshake_len =
        (usize::from(payload[6]) << 16) | (usize::from(payload[7]) << 8) | usize::from(payload[8]);
    assert_eq!(4 + handshake_len, record_len, "handshake length is exact");

    assert_eq!(
        client_hello_host(&payload),
        Some(generate::ALLOWED_HOST),
        "server_name must be extractable"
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

/// Extracts Host or SNI using the same real parsers as production.
fn classified_host(payload: &[u8]) -> Option<&str> {
    adpi_packet::extract_http_host(payload)
        .ok()
        .or_else(|| adpi_packet::extract_sni(payload).ok())
}

/// Reads the server_name extension of a ClientHello payload.
///
/// This is a fixture validator, not the classifier: it only understands the
/// single host_name entry the fixture generator emits. Classification uses
/// `classified_host`, which calls the production parsers.
fn client_hello_host(payload: &[u8]) -> Option<&str> {
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let record = payload.get(5..5 + record_len)?;
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let handshake_len =
        (usize::from(record[1]) << 16) | (usize::from(record[2]) << 8) | usize::from(record[3]);
    let body = record.get(4..4 + handshake_len)?;

    let mut rest = body.get(2 + 32..)?;
    let session_len = usize::from(*rest.first()?);
    rest = rest.get(1 + session_len..)?;
    let cipher_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    rest = rest.get(2 + cipher_len..)?;
    let compression_len = usize::from(*rest.first()?);
    rest = rest.get(1 + compression_len..)?;
    let extensions_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    rest = rest.get(2..2 + extensions_len)?;

    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let data = rest.get(4..4 + len)?;
        if kind == 0 {
            let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
            let list = data.get(2..2 + list_len)?;
            if list.len() < 3 || list[0] != 0 {
                return None;
            }
            let name_len = usize::from(u16::from_be_bytes([list[1], list[2]]));
            return std::str::from_utf8(list.get(3..3 + name_len)?).ok();
        }
        rest = rest.get(4 + len..)?;
    }
    None
}

/// Returns the offset of the first needle in the haystack.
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
