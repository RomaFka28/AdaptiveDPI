//! Интеграция Task 7 Selector с Task 8 Pipeline.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_DIRECT, METRIC_FAIL_OPEN,
    METRIC_FAIL_OPEN_TRANSFORM, METRIC_FLOW_REUSE, METRIC_INJECTED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::selection::{SelectionPolicy, SelectorController, TrafficAttribution};
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traffic::TrafficLedger;
use adpi_core::{
    BreakerConfig, CircuitBreaker, Clock, Controller, FlowProbeOwnership, HandshakeOutcome,
    ProbeOutcome, RuleKey, SelectionRuntime, SwitchReason, HANDSHAKE_FAILURE_METRIC,
};
use adpi_model::{Decision, DomainName, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, PacketView, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST,
    TCP_FLAG_SYN,
};
use adpi_strategies::Strategy;
use proptest::prelude::*;

#[path = "../../../tests/fixtures/generate.rs"]
#[allow(dead_code)]
mod generate;

#[derive(Clone)]
struct SharedClock(Rc<Cell<Duration>>);

impl SharedClock {
    fn new() -> Self {
        Self(Rc::new(Cell::new(Duration::ZERO)))
    }

    fn advance_ms(&self, millis: u64) {
        self.0.set(self.0.get() + Duration::from_millis(millis));
    }
}

impl Clock for SharedClock {
    fn now(&self) -> Duration {
        self.0.get()
    }

    fn wall_clock_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

fn with_source_port(mut packet: adpi_model::PacketRecord, port: u16) -> adpi_model::PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(packet.bytes_mut()).unwrap();
    adpi_packet::fix_tcp_checksum(packet.bytes_mut()).unwrap();
    packet
}

fn handshake(
    packet: adpi_model::PacketRecord,
) -> (adpi_model::PacketRecord, adpi_model::PacketRecord) {
    let source_port = u16::from_be_bytes([packet.bytes[20], packet.bytes[21]]);
    let destination_port = u16::from_be_bytes([packet.bytes[22], packet.bytes[23]]);
    let seq = u32::from_be_bytes([
        packet.bytes[24],
        packet.bytes[25],
        packet.bytes[26],
        packet.bytes[27],
    ]);
    let mut syn = generate::tcp_packet(destination_port, seq.wrapping_sub(1), 0x02, b"");
    syn.bytes_mut()[20..22].copy_from_slice(&source_port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(syn.bytes_mut()).unwrap();
    adpi_packet::fix_tcp_checksum(syn.bytes_mut()).unwrap();
    (syn, packet)
}

fn flow_of(packet: &adpi_model::PacketRecord) -> adpi_model::FlowKey {
    PacketView::parse(&packet.bytes, &packet.addr)
        .unwrap()
        .flow_key()
}

fn candidates(domain: &DomainName, ids: &[&str]) -> BTreeMap<DomainName, Vec<StrategyId>> {
    let mut map = BTreeMap::new();
    map.insert(
        domain.clone(),
        ids.iter().map(|id| StrategyId::new(*id)).collect(),
    );
    map
}

fn config() -> PipelineConfig {
    PipelineConfig {
        strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 5).unwrap()].into(),
        ..PipelineConfig::default()
    }
}

#[test]
fn controller_without_timestamp_fails_open() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    assert_eq!(
        controller.decide(&flow_of(&input), Some(&domain)),
        Decision::Direct
    );
}

#[test]
fn pipeline_uses_selector_controller() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split"))
    );
}

#[test]
fn selector_controller_pins_the_flow() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    let first = controller.decide_at(&flow, Some(&domain), Duration::ZERO);
    let second = controller.decide(&flow, Some(&domain));
    assert_eq!(first, Decision::Apply(StrategyId::new("split")));
    assert_eq!(second, first);
    assert!(controller.complete_handshake(&flow));
    assert!(controller.pinned_strategy(&flow).is_none());
}

#[test]
fn pipeline_keeps_pin_until_handshake_outcome() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, first) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let retransmission = generate::http_get(generate::ALLOWED_HOST, 2);
    let flow = flow_of(&first);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, first, retransmission]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    pipeline.record_success(
        &flow,
        &domain,
        &StrategyId::new("split"),
        Duration::from_millis(10),
    );
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn pending_flow_activity_refreshes_its_ttl() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, first) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let second = generate::http_get(generate::ALLOWED_HOST, 2);
    let flow = flow_of(&first);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_millis(10),
            ..config()
        },
        FakePacketSource::new([syn, first, second]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    clock.advance_ms(5);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    clock.advance_ms(6);
    pipeline.prune_pending_handshakes();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
}

#[test]
fn pending_capacity_prunes_expired_handshakes_before_denying() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (first_syn, first) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let (second_syn, second) = handshake(with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_516,
    ));
    let (third_syn, third) = handshake(with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_517,
    ));
    let first_flow = flow_of(&first);
    let second_flow = flow_of(&second);
    let third_flow = flow_of(&third);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_capacity: 2,
            flow_ttl: Duration::from_millis(1),
            ..config()
        },
        FakePacketSource::new([first_syn, first, second_syn, second, third_syn, third]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    clock.advance_ms(2);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(pipeline.controller().pinned_strategy(&first_flow).is_none());
    assert!(pipeline
        .controller()
        .pinned_strategy(&second_flow)
        .is_none());
    assert!(pipeline.controller().pinned_strategy(&third_flow).is_some());
}
#[test]
fn capacity_prune_releases_expired_pins_before_a_new_handshake() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (first_syn, first) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let (second_syn, second) = handshake(with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_516,
    ));
    let first_flow = flow_of(&first);
    let second_flow = flow_of(&second);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_capacity: 1,
            flow_ttl: Duration::from_millis(1),
            ..config()
        },
        FakePacketSource::new([first_syn, first, second_syn, second]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    clock.advance_ms(2);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(pipeline.controller().pinned_strategy(&first_flow).is_none());
    assert!(pipeline
        .controller()
        .pinned_strategy(&second_flow)
        .is_some());
}
#[test]
fn failure_feedback_records_the_outcome_and_releases_the_pin() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split")),
        "the failure feedback test needs a live pin to release"
    );
    pipeline.record_failure(
        &flow,
        &domain,
        &StrategyId::new("split"),
        Duration::from_millis(25),
    );
    let state = pipeline.controller().domain_state(&domain).unwrap();
    let score = state.score(&StrategyId::new("split")).unwrap();
    assert_eq!(score.attempts(), 1);
    assert_eq!(score.successes(), 0);
    assert_eq!(score.consecutive_failures(), 1);
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn explicit_shutdown_releases_all_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split")),
        "explicit shutdown needs a live pin to release"
    );
    pipeline.shutdown();
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Shutdown);
}

#[test]
fn source_end_releases_all_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    pipeline.run_next().unwrap();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Shutdown);
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn pruning_expired_handshakes_releases_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_millis(1),
            ..config()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    pipeline.run_next().unwrap();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    clock.advance_ms(2);
    pipeline.prune_pending_handshakes();
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn candidate_update_invalidates_old_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    pipeline.run_next().unwrap();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    pipeline
        .controller_mut()
        .set_candidates(candidates(&domain, &["other"]));
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
    let next = with_source_port(generate::http_get(generate::ALLOWED_HOST, 1), 51_516);
    assert_eq!(
        pipeline.controller_mut().decide_at(
            &flow_of(&next),
            Some(&domain),
            Duration::from_millis(1)
        ),
        Decision::Apply(StrategyId::new("other"))
    );
}

#[test]
fn live_policy_replacement_keeps_pins_and_new_flows_use_new_candidates() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split"))
    );

    pipeline.controller_mut().replace_policy(
        SelectionPolicy::default(),
        candidates(&domain, &["other"]),
        Duration::from_millis(1),
    );

    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split")),
        "a live policy swap must not clear an active pin"
    );
    assert_eq!(
        pipeline
            .controller_mut()
            .decide_at(&flow, Some(&domain), Duration::from_millis(1)),
        Decision::Apply(StrategyId::new("split")),
        "the pinned flow keeps its strategy until handshake completion"
    );

    let next = with_source_port(generate::http_get(generate::ALLOWED_HOST, 1), 51_516);
    assert_eq!(
        pipeline.controller_mut().decide_at(
            &flow_of(&next),
            Some(&domain),
            Duration::from_millis(1)
        ),
        Decision::Apply(StrategyId::new("other")),
        "a new flow sees the new candidate set"
    );
}

#[test]
fn pipeline_records_feedback_and_updates_candidates() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    pipeline.run_next().unwrap();
    pipeline.record_success(
        &flow,
        &domain,
        &StrategyId::new("split"),
        Duration::from_millis(10),
    );
    let state = pipeline.controller().domain_state(&domain).unwrap();
    assert_eq!(
        state.score(&StrategyId::new("split")).unwrap().attempts(),
        1
    );

    pipeline
        .controller_mut()
        .set_candidates(candidates(&domain, &["split", "other"]));
    assert_eq!(
        pipeline
            .controller()
            .domain_state(&domain)
            .unwrap()
            .current(),
        Some(&StrategyId::new("split"))
    );
}

#[test]
fn unknown_domain_and_empty_candidates_fail_open() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let unknown = DomainName::parse(generate::UNKNOWN_HOST).unwrap();
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::UNKNOWN_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "a host outside the candidate map must stay direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, input.clone()]);
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow_of(&input)),
        None
    );
    assert!(
        pipeline.controller().domain_state(&unknown).is_none(),
        "a domain without candidates must stay direct without allocating selector state"
    );
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);

    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &[]),
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "no candidates must stay direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, input.clone()]);
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow_of(&input)),
        None
    );
    assert!(
        pipeline.controller().domain_state(&domain).is_none(),
        "an empty candidate list must stay direct without allocating selector state"
    );
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn unknown_strategy_releases_the_pin() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["missing"]),
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
    assert_eq!(
        pipeline
            .controller()
            .domain_state(&domain)
            .and_then(|state| state.current().cloned()),
        Some(StrategyId::new("missing")),
        "the selector did pin the configured candidate before the pipeline released it"
    );
}

#[test]
fn new_isn_on_a_reused_flow_resets_pin_and_transforms_again() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let first_syn = generate::tcp_packet(generate::HTTP_PORT, 1_000, 0x02, b"");
    let first = generate::http_get(generate::ALLOWED_HOST, 1_001);
    let payload_len = u32::try_from(generate::http_request_payload(generate::ALLOWED_HOST).len())
        .expect("the request fits in u32");
    let rst = generate::tcp_packet(generate::HTTP_PORT, 1_001 + payload_len, 0x04, b"");
    let second_syn = generate::tcp_packet(generate::HTTP_PORT, 5_000, 0x02, b"");
    let second = generate::http_get(generate::ALLOWED_HOST, 5_001);
    let flow = flow_of(&first);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([
            first_syn.clone(),
            first.clone(),
            rst.clone(),
            second_syn.clone(),
            second.clone(),
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(first_syn)
    );
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split"))
    );
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(rst));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second_syn),
        "a new ISN on the reused five-tuple is a new connection"
    );
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        None,
        "the new connection must not inherit the old pin"
    );
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(StrategyId::new("split"))
    );
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 2);
    assert_eq!(pipeline.sink().len(), 7, "two SYNs, two splits, RST");
}

#[test]
fn noop_strategy_releases_the_pin_and_counts_fail_open() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let (syn, input) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
    let flow = flow_of(&input);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["tls-split"]),
    ));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone())
    );
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        None,
        "a no-op plan must not leave a handshake pin behind"
    );
    assert_eq!(pipeline.sink().len(), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 1);
}

fn tls_split_strategy() -> Strategy {
    Strategy::tls_record_split(StrategyId::new("split"), 5).expect("valid TLS split profile")
}

fn inbound_on(client_port: u16, seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    let mut packet = generate::tcp_packet(generate::HTTPS_PORT, seq, flags, payload);
    packet.bytes_mut()[12..16].copy_from_slice(&generate::SERVER_IP);
    packet.bytes_mut()[16..20].copy_from_slice(&generate::CLIENT_IP);
    packet.bytes_mut()[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    packet.bytes_mut()[22..24].copy_from_slice(&client_port.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet.addr = PacketAddr::inbound();
    packet
}

fn server_hello_payload() -> Vec<u8> {
    vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]
}

fn inbound_server_hello(client_port: u16) -> PacketRecord {
    inbound_on(
        client_port,
        1_000,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &server_hello_payload(),
    )
}

fn inbound_rst(client_port: u16) -> PacketRecord {
    inbound_on(client_port, 1_000, TCP_FLAG_RST, &[])
}

/// Inbound TCP segment with an explicit TTL, so the RST-origin classifier
/// sees a chosen hop distance.
fn inbound_with_ttl(
    client_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
    ttl: u8,
) -> PacketRecord {
    let mut packet = inbound_on(client_port, seq, flags, payload);
    packet.bytes_mut()[8] = ttl;
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet
}

#[test]
fn prune_publishes_the_traffic_summary_into_the_selection_status() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let client = 48_000_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 10, 0x02, &[]),
        client,
    );
    let hello_packet = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 11, 0x18, &hello),
        client,
    );
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([
            syn,
            hello_packet,
            inbound_server_hello(client),
            inbound_on(client, 1_100, TCP_FLAG_PSH | TCP_FLAG_ACK, &[0x17; 500]),
        ]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    while pipeline.run_next().unwrap() != PipelineStep::Shutdown {}
    // The idle bound flushes the staged counters into the published summary.
    clock.advance_ms(130_000);
    pipeline.prune_pending_handshakes();

    let status = pipeline.controller().selection_status();
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in selection status");
    assert_eq!(
        selection.traffic.server_bytes_after_hello, 500,
        "the packet thread publishes its traffic summary"
    );
    assert!(
        selection.traffic.attribution.is_some(),
        "a projected summary carries its attribution"
    );
}

/// Writes huge, saturated and unattributed traffic into the selector runtime,
/// exactly through the production publication hook.
fn poison_selector_traffic(controller: &SelectorController) {
    let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).unwrap());
    let ip = Ipv4Addr::from(generate::SERVER_IP);
    let flow = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    let mut ledger = TrafficLedger::new(8);
    for reason in [
        TrafficAttribution::NoHello,
        TrafficAttribution::Unclassified,
        TrafficAttribution::Evicted,
        TrafficAttribution::IdleGap,
        TrafficAttribution::Ipv6,
        TrafficAttribution::LateEvent,
    ] {
        ledger.on_loss(reason);
    }
    ledger.on_hello(flow, &rule, ip, &StrategyId::new("split"), Duration::ZERO);
    ledger.on_server_hello(flow, 9, 9, Duration::ZERO);
    ledger.on_server_payload(flow, usize::MAX, Duration::ZERO);
    ledger.on_server_payload(flow, usize::MAX, Duration::ZERO);
    ledger.on_client_payload(flow, &[0x17; 64], Duration::ZERO);
    ledger.flush();
    controller.publish_traffic(&ledger);
}

/// Runs the same packets, poisoning traffic after the marked steps.
fn run_selector_with_poison(packets: &[PacketRecord], poison: &[bool]) -> Vec<String> {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets.to_vec()),
        FakePacketSink::new(),
        SharedClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    let mut steps = Vec::new();
    let mut index = 0;
    loop {
        let step = pipeline.run_next().unwrap();
        steps.push(format!("{step:?}"));
        if step == PipelineStep::Shutdown {
            break;
        }
        if poison[index % poison.len()] {
            poison_selector_traffic(pipeline.controller());
        }
        index += 1;
    }
    steps
}

proptest! {
    #[test]
    fn traffic_never_changes_a_selector_decision(poison in prop::collection::vec(any::<bool>(), 1..8)) {
        let (syn, hello) = handshake(generate::http_get(generate::ALLOWED_HOST, 1));
        let packets = vec![syn, hello];
        let clean = run_selector_with_poison(&packets, &vec![false; poison.len()]);
        let poisoned = run_selector_with_poison(&packets, &poison);
        prop_assert_eq!(poisoned, clean);
    }
}

#[test]
fn auto_switch_is_off_until_explicitly_enabled() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let flow = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));

    assert!(!controller.auto_switch());
    assert!(!controller.selection_status().auto_switch);
    controller.decide_at(&flow, Some(&domain), Duration::ZERO);
    controller.record_outcome(
        &flow,
        &domain,
        &StrategyId::new("split"),
        HandshakeOutcome::Success,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );

    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(
        state.score(&StrategyId::new("split")).unwrap().attempts(),
        0,
        "a disabled auto_switch must not record handshake outcomes"
    );

    // The new status fields keep their zero values: the disabled gate neither
    // probes nor quarantines, and it does not invent a probe verdict.
    let status = controller.selection_status();
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in selection status");
    assert_eq!(selection.probe_attempts, 0);
    assert_eq!(selection.probe_budget_remaining, 12);
    assert!(selection.quarantined.is_empty());
    assert_eq!(selection.last_probe_outcome, ProbeOutcome::None);
    assert_eq!(selection.active_strategy, Some(StrategyId::new("split")));
    assert_eq!(selection.switches, 0);
}

#[test]
fn outcome_success_updates_ewma_wilson_and_series() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = StrategyId::new("split");
    let flow = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    controller.set_auto_switch(true);
    assert!(controller.auto_switch());
    controller.decide_at(&flow, Some(&domain), Duration::ZERO);

    controller.record_outcome(
        &flow,
        &domain,
        &strategy,
        HandshakeOutcome::Success,
        Duration::from_millis(2),
        Duration::from_secs(1),
    );

    let state = controller.domain_state(&domain).expect("domain state");
    let score = state.score(&strategy).unwrap();
    assert_eq!(score.attempts(), 1);
    assert_eq!(score.successes(), 1);
    assert_eq!(score.consecutive_failures(), 0);
    assert!(
        score.wilson_lower_bound() > 0.0,
        "success must feed the Wilson lower bound, not bypass it"
    );
    assert_eq!(
        score.ewma_latency(),
        Duration::from_millis(2),
        "outcome latency must feed the EWMA latency"
    );

    let status = controller.selection_status();
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in selection status");
    assert_eq!(selection.active_strategy, Some(strategy));
    assert_eq!(selection.switches, 0);
    assert_eq!(selection.last_switch_reason, None);
}

#[test]
fn reset_timeout_and_bounded_retransmit_lower_the_score_and_open_the_breaker() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = StrategyId::new("split");
    let flow = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    controller.set_auto_switch(true);
    controller.decide_at(&flow, Some(&domain), Duration::ZERO);

    for (offset, outcome) in [
        HandshakeOutcome::Reset,
        HandshakeOutcome::Timeout,
        HandshakeOutcome::Retransmit,
    ]
    .into_iter()
    .enumerate()
    {
        controller.record_outcome(
            &flow,
            &domain,
            &strategy,
            outcome,
            Duration::from_millis(100),
            Duration::from_secs(offset as u64 + 1),
        );
    }

    let state = controller.domain_state(&domain).expect("domain state");
    let score = state.score(&strategy).unwrap();
    assert_eq!(score.attempts(), 3);
    assert_eq!(score.successes(), 0);
    assert_eq!(score.consecutive_failures(), 3);
    assert!(
        state
            .breaker(&strategy)
            .is_some_and(|breaker| breaker.state().blocks(Duration::from_secs(10))),
        "a series of real failures must open the strategy breaker"
    );

    let next = flow_of(&generate::http_get(generate::ALLOWED_HOST, 2));
    assert_eq!(
        controller.decide_at(&next, Some(&domain), Duration::from_secs(10)),
        Decision::Direct,
        "an open breaker leaves no eligible candidate and forces direct"
    );
}

#[test]
fn outcome_driven_switch_respects_dwell_and_never_flaps() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_501,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    // Candidate B wins eight samples and a clear score advantage.
    let probe_flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_502,
    ));
    for second in 1..=8_u64 {
        controller.record_outcome(
            &probe_flow,
            &domain,
            &candidate,
            HandshakeOutcome::Success,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let state = controller.domain_state(&domain).unwrap();
    assert_eq!(state.score(&candidate).unwrap().attempts(), 8);
    assert!(
        state.score(&candidate).unwrap().score() > 0.05,
        "candidate score {}",
        state.score(&candidate).unwrap().score()
    );

    // Inside minimum dwell the advantage must not switch.
    let early = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_503,
    ));
    assert_eq!(
        controller.decide_at(&early, Some(&domain), Duration::from_secs(30)),
        Decision::Apply(current.clone()),
        "hysteresis and dwell must suppress an early switch"
    );

    // Once dwell elapsed, the proven candidate takes over.
    let switch = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_504,
    ));
    assert_eq!(
        controller.decide_at(&switch, Some(&domain), Duration::from_secs(61)),
        Decision::Apply(candidate.clone())
    );
    let status = controller.selection_status();
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in selection status");
    assert_eq!(selection.active_strategy, Some(candidate.clone()));
    assert_eq!(selection.switches, 1);
    assert_eq!(
        selection.last_switch_reason,
        Some(SwitchReason::SustainedAdvantage)
    );

    // Immediate evidence favouring the old strategy cannot flap back inside
    // the new dwell window.
    for second in 62..=70_u64 {
        controller.record_outcome(
            &probe_flow,
            &domain,
            &current,
            HandshakeOutcome::Success,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let no_flap = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 5),
        51_505,
    ));
    assert_eq!(
        controller.decide_at(&no_flap, Some(&domain), Duration::from_secs(70)),
        Decision::Apply(candidate.clone()),
        "dwell must prevent a switch on every fresh sample"
    );
    let state = controller.domain_state(&domain).unwrap();
    assert_eq!(state.switches(), 1, "no flap means no extra switch");
    assert_eq!(
        state.switch_budget().max(),
        6,
        "the hourly per-domain budget stays at the spec limit"
    );
    assert_eq!(state.switch_budget().count(Duration::from_secs(70)), 1);
}

#[test]
fn sleep_releases_pin_without_charging_the_candidate_for_a_late_reply() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = SharedClock::new();
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    controller.set_auto_switch(true);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b"");
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&hello);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![tls_split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, hello, inbound_server_hello(generate::CLIENT_PORT)]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);
    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let strategy = StrategyId::new("split");
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(strategy.clone())
    );
    clock.advance_ms(130_000);
    pipeline.cancel_pending_observations();
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
    pipeline.prune_pending_handshakes();
    pipeline.run_next().unwrap();
    let state = pipeline.controller().domain_state(&domain).unwrap();
    assert_eq!(state.score(&strategy).unwrap().attempts(), 0);
}

#[test]
fn pipeline_success_outcome_reaches_the_selector() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = FakeClock::new();
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    controller.set_auto_switch(true);

    let syn = generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b"");
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let server = inbound_server_hello(generate::CLIENT_PORT);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![tls_split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([
            syn,
            hello,
            server.clone(),
            inbound_rst(generate::CLIENT_PORT),
        ]),
        FakePacketSink::new(),
        clock,
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(server)
    );

    pipeline.run_next().expect("late reset after ServerHello");
    let state = pipeline.controller().domain_state(&domain).unwrap();
    let score = state.score(&StrategyId::new("split")).unwrap();
    assert_eq!(score.attempts(), 1);
    assert_eq!(score.successes(), 1);
    let status = pipeline.controller().selection_status();
    assert!(status.auto_switch);
    assert_eq!(
        status
            .domains
            .iter()
            .find(|entry| entry.domain == domain)
            .and_then(|entry| entry.active_strategy.clone()),
        Some(StrategyId::new("split"))
    );
}

#[test]
fn pipeline_reset_outcomes_open_the_breaker_and_force_direct() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = FakeClock::new();
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    controller.set_auto_switch(true);

    let mut packets = Vec::new();
    for flow_index in 0..3_u16 {
        let port = generate::CLIENT_PORT + flow_index;
        let syn = with_source_port(
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            port,
        );
        let hello = with_source_port(generate::tls_client_hello(generate::ALLOWED_HOST, 1), port);
        packets.push(syn);
        packets.push(hello);
        packets.push(inbound_rst(port));
    }
    let next_syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
        generate::CLIENT_PORT + 9,
    );
    let next_hello = with_source_port(
        generate::tls_client_hello(generate::ALLOWED_HOST, 1),
        generate::CLIENT_PORT + 9,
    );
    packets.push(next_syn.clone());
    packets.push(next_hello.clone());

    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![tls_split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    for index in 0..9 {
        assert!(matches!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(_) | PipelineStep::Injected(_)
        ));
        if index == 2 || index == 5 || index == 8 {
            clock.advance_ms(1);
        }
    }
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(next_syn),
        "the new SYN is direct"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(next_hello),
        "an open strategy breaker must leave the new handshake direct"
    );
    let state = pipeline.controller().domain_state(&domain).unwrap();
    assert!(
        state
            .breaker(&StrategyId::new("split"))
            .is_some_and(|breaker| breaker.state().blocks(Duration::from_secs(10))),
        "three bounded Reset outcomes must open the strategy breaker"
    );
}

#[test]
fn shared_runtime_publishes_the_active_strategy_for_status() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
        Arc::clone(&runtime),
    );
    assert!(!runtime.status().auto_switch);

    controller.set_auto_switch(true);
    let flow = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    assert_eq!(
        controller.decide_at(&flow, Some(&domain), Duration::ZERO),
        Decision::Apply(StrategyId::new("split"))
    );

    let status = runtime.status();
    assert!(status.auto_switch);
    let selection = status
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("the packet-thread snapshot is visible to status");
    assert_eq!(selection.active_strategy, Some(StrategyId::new("split")));

    controller.set_auto_switch(false);
    assert!(!runtime.status().auto_switch);
}

#[test]
fn runtime_publishes_probe_budget_and_quarantine_status() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        candidates(&domain, &["a", "b"]),
        Arc::clone(&runtime),
    );
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_671,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(StrategyId::new("a"))
    );
    for second in 1..=3_u64 {
        controller.record_outcome(
            &first,
            &domain,
            &StrategyId::new("a"),
            HandshakeOutcome::Reset,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let published = runtime.status();
    let selection = published
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in published status");
    assert_eq!(
        selection.quarantined,
        vec![(StrategyId::new("a"), Duration::from_secs(60))]
    );
    assert_eq!(selection.probe_attempts, 0);
    assert_eq!(selection.probe_budget_remaining, 12);
    assert_eq!(selection.last_probe_outcome, ProbeOutcome::None);

    let probe = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_672,
    ));
    assert_eq!(
        controller.decide_at(&probe, Some(&domain), Duration::from_secs(3)),
        Decision::Probe(StrategyId::new("b"))
    );
    controller.record_outcome(
        &probe,
        &domain,
        &StrategyId::new("b"),
        HandshakeOutcome::Success,
        Duration::from_millis(1),
        Duration::from_secs(3),
    );

    let published = runtime.status();
    let selection = published
        .domains
        .iter()
        .find(|entry| entry.domain == domain)
        .expect("domain in published status");
    assert_eq!(
        selection.probe_attempts, 1,
        "the published snapshot must see the reservation"
    );
    assert_eq!(selection.probe_budget_remaining, 11);
    assert_eq!(
        selection.last_probe_outcome,
        ProbeOutcome::Success,
        "the probe verdict is published, not only kept in the packet thread"
    );
}

#[test]
fn published_status_expires_quarantine_after_the_cooldown() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        candidates(&domain, &["a"]),
        Arc::clone(&runtime),
    );
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_681,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(StrategyId::new("a"))
    );
    for second in 1..=3_u64 {
        controller.record_outcome(
            &first,
            &domain,
            &StrategyId::new("a"),
            HandshakeOutcome::Reset,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    assert_eq!(
        runtime.status().domains[0].quarantined,
        vec![(StrategyId::new("a"), Duration::from_secs(60))]
    );

    // With the gate off no outcome arrives, only the local decision observes
    // that the cooldown has passed. The published snapshot must not freeze on
    // the old quarantine row.
    controller.set_auto_switch(false);
    let generation = controller.status_generation();

    let recovered = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_682,
    ));
    assert_eq!(
        controller.decide_at(&recovered, Some(&domain), Duration::from_secs(63)),
        Decision::Apply(StrategyId::new("a"))
    );

    assert!(
        controller.status_generation() > generation,
        "a cooldown expiry is a status change and must bump the generation"
    );
    let published = runtime.status();
    assert!(
        published.domains[0].quarantined.is_empty(),
        "the published snapshot must drop the expired quarantine row"
    );
    assert_eq!(
        published.domains[0].active_strategy,
        Some(StrategyId::new("a"))
    );
}

#[test]
fn published_status_rolls_the_probe_window_forward() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let policy = SelectionPolicy {
        switch_window: Duration::from_secs(10),
        ..SelectionPolicy::default()
    };
    let mut controller = SelectorController::with_runtime(
        policy,
        candidates(&domain, &["a", "b"]),
        Arc::clone(&runtime),
    );
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_691,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(StrategyId::new("a"))
    );
    for second in 1..=3_u64 {
        controller.record_outcome(
            &first,
            &domain,
            &StrategyId::new("a"),
            HandshakeOutcome::Reset,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let probe = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_692,
    ));
    assert_eq!(
        controller.decide_at(&probe, Some(&domain), Duration::from_secs(3)),
        Decision::Probe(StrategyId::new("b"))
    );
    let published = runtime.status();
    assert_eq!(published.domains[0].probe_attempts, 1);
    assert_eq!(published.domains[0].probe_budget_remaining, 11);

    controller.set_auto_switch(false);
    let generation = controller.status_generation();

    // The 10 s probe window has rolled over. A decision at t=20 observes it
    // even though no new probe was issued.
    let later = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_693,
    ));
    assert_eq!(
        controller.decide_at(&later, Some(&domain), Duration::from_secs(20)),
        Decision::Direct
    );

    assert!(
        controller.status_generation() > generation,
        "a probe-window rollover is a status change"
    );
    let published = runtime.status();
    assert_eq!(
        published.domains[0].probe_attempts, 0,
        "the published snapshot must stop counting an expired probe"
    );
    assert_eq!(published.domains[0].probe_budget_remaining, 12);
}

#[test]
fn an_earlier_decision_does_not_rewind_the_status_clock() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        candidates(&domain, &["a", "b"]),
        Arc::clone(&runtime),
    );
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_701,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(StrategyId::new("a"))
    );
    for second in 1..=3_u64 {
        controller.record_outcome(
            &first,
            &domain,
            &StrategyId::new("a"),
            HandshakeOutcome::Reset,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    // The breaker opened at t=3. An out-of-order decision at t=2 must not move
    // the observed status clock backwards and inflate the remaining cooldown.
    let stale = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_702,
    ));
    assert_eq!(
        controller.decide_at(&stale, Some(&domain), Duration::from_secs(2)),
        Decision::Probe(StrategyId::new("b"))
    );

    let published = runtime.status();
    assert_eq!(
        published.domains[0].quarantined,
        vec![(StrategyId::new("a"), Duration::from_secs(60))],
        "status must use the latest observed time (t=3), not the earlier decision time"
    );
    assert_eq!(published.domains[0].probe_attempts, 1);
}

#[test]
fn unknown_domain_decisions_do_not_bump_or_publish_status() {
    let runtime = Arc::new(SelectionRuntime::new());
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        BTreeMap::new(),
        Arc::clone(&runtime),
    );
    let generation = controller.status_generation();
    let first = flow_of(&generate::http_get(generate::ALLOWED_HOST, 1));
    let second = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_601,
    ));

    assert_eq!(
        controller.decide_at(
            &first,
            Some(&DomainName::parse(generate::ALLOWED_HOST).unwrap()),
            Duration::ZERO
        ),
        Decision::Direct
    );
    assert_eq!(
        controller.decide_at(
            &second,
            Some(&DomainName::parse(generate::ALLOWED_HOST).unwrap()),
            Duration::from_secs(1)
        ),
        Decision::Direct
    );

    assert_eq!(
        controller.status_generation(),
        generation,
        "a domain without candidates never becomes observable state"
    );
    assert!(
        runtime.status().domains.is_empty(),
        "unknown-domain direct decisions must not publish a selection snapshot"
    );
}

#[test]
fn disabling_auto_switch_stops_adaptive_decisions() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_611,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    let evidence = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_612,
    ));
    for second in 1..=8_u64 {
        controller.record_outcome(
            &evidence,
            &domain,
            &candidate,
            HandshakeOutcome::Success,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    controller.set_auto_switch(false);
    assert!(!controller.auto_switch());

    let next = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_613,
    ));
    assert_eq!(
        controller.decide_at(&next, Some(&domain), Duration::from_secs(61)),
        Decision::Apply(current.clone()),
        "disabled auto_switch must not promote a candidate from historical scores"
    );
    let status = controller.selection_status();
    assert!(!status.auto_switch);
    assert_eq!(
        status.domains[0].active_strategy,
        Some(current),
        "the active strategy stays explicit until adaptation is re-enabled"
    );
    assert_eq!(status.domains[0].switches, 0);
}

#[test]
fn disabled_auto_switch_recovers_the_current_strategy_after_cooldown_without_switching() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let current = StrategyId::new("a");
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_631,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    // Three failures without a success open the domain breaker at t=3s for the
    // default 60s cooldown, so it becomes usable again at t=63s.
    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_632,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    assert_eq!(
        controller
            .domain_state(&domain)
            .expect("domain state")
            .breaker(&current)
            .expect("breaker")
            .state(),
        CircuitBreaker::Open(Duration::from_secs(63))
    );

    controller.set_auto_switch(false);
    assert!(!controller.auto_switch());

    let blocked = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_633,
    ));
    assert_eq!(
        controller.decide_at(&blocked, Some(&domain), Duration::from_secs(30)),
        Decision::Direct,
        "an open breaker must still cut traffic off while adaptation is disabled"
    );
    let status = controller.selection_status();
    assert!(!status.auto_switch);
    assert_eq!(
        status.domains[0].active_strategy,
        Some(current.clone()),
        "status names the explicit strategy that recovery will restore"
    );

    let recovered = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_634,
    ));
    assert_eq!(
        controller.decide_at(&recovered, Some(&domain), Duration::from_secs(63)),
        Decision::Apply(current.clone()),
        "after cooldown the disabled gate restores the current strategy instead of stranding it in Direct forever"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(
        state.breaker(&current).expect("breaker").state(),
        CircuitBreaker::HalfOpen,
        "recovery applies the strategy without faking a success; real traffic closes the breaker"
    );
    assert_eq!(
        state.switches(),
        0,
        "gate-off recovery is not an adaptive switch"
    );
    assert_eq!(
        controller.selection_status().domains[0].active_strategy,
        Some(current),
        "status reports the strategy that traffic actually receives after recovery"
    );
}

#[test]
fn passive_failover_is_off_by_default_and_stays_direct_on_an_open_breaker() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let current = StrategyId::new("a");
    let mut controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["a", "b"]));
    // The admin gate is the only source of breaker evidence while passive
    // failover is off; it is turned off again before the decision under test.
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_651,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_652,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    controller.set_auto_switch(false);

    let blocked = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_653,
    ));
    assert_eq!(
        controller.decide_at(&blocked, Some(&domain), Duration::from_secs(30)),
        Decision::Direct,
        "without the opt-in an open breaker must keep the old Direct decision"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(state.current(), Some(&current));
    assert_eq!(state.switches(), 0);
    assert_eq!(state.last_switch_reason(), None);
    assert_eq!(state.switch_budget().count(Duration::from_secs(30)), 0);
}

#[test]
fn passive_failover_switches_to_the_next_candidate_when_the_breaker_opens() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_661,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    // auto_switch stays off: passive failover records its own failure signal.
    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_662,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(
        state.breaker(&current).expect("breaker").state(),
        CircuitBreaker::Open(Duration::from_secs(63))
    );
    assert_eq!(state.switches(), 0, "tripping a breaker is not a switch");

    let next = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_663,
    ));
    assert_eq!(
        controller.decide_at(&next, Some(&domain), Duration::from_secs(10)),
        Decision::Apply(candidate.clone()),
        "an open breaker fails the domain over to the next usable candidate"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(state.current(), Some(&candidate));
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerFailover)
    );
    assert_eq!(state.switches(), 1);
    assert_eq!(state.switch_budget().count(Duration::from_secs(10)), 1);

    let later = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_664,
    ));
    assert_eq!(
        controller.decide_at(&later, Some(&domain), Duration::from_secs(20)),
        Decision::Apply(candidate.clone()),
        "new flows stay on the candidate while the old strategy is still open"
    );
    assert_eq!(
        controller.domain_state(&domain).expect("state").switches(),
        1
    );
}

#[test]
fn passive_failover_updates_only_the_breaker_not_scores_or_the_global_breaker() {
    let first_domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let second_domain = DomainName::parse("other.example").unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut rules = candidates(&first_domain, &["a", "b"]);
    rules.insert(
        second_domain.clone(),
        vec![current.clone(), candidate.clone()],
    );
    let mut controller = SelectorController::new(policy, rules);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_701,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&first_domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );
    let other = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_702,
    ));
    assert_eq!(
        controller.decide_at(&other, Some(&second_domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    // Twelve passive failures are enough to open the global breaker in the
    // adaptive path. Passive-only recording must leave it closed: the global
    // breaker is a diffuse-degradation signal, not a per-domain failover count.
    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_703,
    ));
    for second in 1..=12_u64 {
        controller.record_outcome(
            &failing,
            &first_domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let state = controller
        .domain_state(&first_domain)
        .expect("first domain state");
    assert_eq!(
        state.score(&current).expect("score").attempts(),
        0,
        "passive failover must not pre-load adaptive history"
    );
    assert_eq!(state.score(&current).expect("score").successes(), 0);
    assert_eq!(
        state.breaker(&current).expect("breaker").state(),
        CircuitBreaker::Open(Duration::from_secs(63)),
        "the breaker still receives the failure signal"
    );
    assert_eq!(
        controller.global_breaker().state(),
        CircuitBreaker::Closed,
        "passive outcomes must not feed the global breaker"
    );

    let failover = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_704,
    ));
    assert_eq!(
        controller.decide_at(&failover, Some(&first_domain), Duration::from_secs(13)),
        Decision::Apply(candidate.clone()),
        "failover still works with scores untouched"
    );
    let unaffected = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 5),
        51_705,
    ));
    assert_eq!(
        controller.decide_at(&unaffected, Some(&second_domain), Duration::from_secs(13)),
        Decision::Apply(current.clone()),
        "another domain is unaffected by passive failures"
    );

    let success = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 6),
        51_706,
    ));
    controller.record_outcome(
        &success,
        &first_domain,
        &candidate,
        HandshakeOutcome::Success,
        Duration::from_millis(1),
        Duration::from_secs(14),
    );
    let state = controller
        .domain_state(&first_domain)
        .expect("first domain state");
    assert_eq!(
        state.score(&candidate).expect("score").attempts(),
        0,
        "passive successes must not change the adaptive score either"
    );
    assert_eq!(state.switches(), 1);
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerFailover)
    );
}

#[test]
fn passive_failover_promotes_a_recovered_half_open_candidate() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_711,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    // The candidate cools down first (t=63s); the current strategy opens later
    // (t=72s), so at t=64s only the candidate is past its cooldown.
    let failing_candidate = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_712,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing_candidate,
            &domain,
            &candidate,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let failing_current = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_713,
    ));
    for second in 10..=12_u64 {
        controller.record_outcome(
            &failing_current,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let blocked = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_714,
    ));
    // В пассивном режиме доменную пробу никто не выдаёт, поэтому
    // восстановившийся кандидат — последний шанс избежать Direct.
    assert_eq!(
        controller.decide_at(&blocked, Some(&domain), Duration::from_secs(64)),
        Decision::Apply(candidate.clone()),
        "a recovered half-open candidate is promoted as the last resort"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(
        state
            .breaker(&candidate)
            .expect("candidate breaker")
            .state(),
        CircuitBreaker::HalfOpen,
        "the promotion is a traffic attempt, not a recorded success"
    );
    assert_eq!(state.current(), Some(&candidate));
    assert_eq!(state.switches(), 1);
    assert_eq!(
        state.probe_attempts(Duration::from_secs(64)),
        0,
        "the candidate check must not consume the probe budget"
    );
}

#[test]
fn passive_failover_publishes_only_when_the_breaker_state_changes() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let current = StrategyId::new("a");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_721,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );
    let baseline = controller.status_generation();

    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_722,
    ));
    // The default breaker needs three failures: the first two are recorded
    // without changing its state, so the published snapshot must not move.
    for second in 1..=2_u64 {
        controller.record_outcome(
            &failing,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
        assert_eq!(
            controller.status_generation(),
            baseline,
            "a failure below the breaker threshold must not republish the domain list"
        );
    }

    controller.record_outcome(
        &failing,
        &domain,
        &current,
        HandshakeOutcome::Timeout,
        Duration::from_millis(1),
        Duration::from_secs(3),
    );
    assert!(
        controller.status_generation() > baseline,
        "the failure that opens the breaker is a real state change and publishes"
    );
}

#[test]
fn passive_failover_stays_direct_when_every_candidate_is_blocked() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_671,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current.clone())
    );

    let failing_current = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_672,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing_current,
            &domain,
            &current,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let failing_candidate = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_673,
    ));
    for second in 4..=6_u64 {
        controller.record_outcome(
            &failing_candidate,
            &domain,
            &candidate,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }

    let blocked = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_674,
    ));
    assert_eq!(
        controller.decide_at(&blocked, Some(&domain), Duration::from_secs(7)),
        Decision::Direct,
        "a blocked candidate must never be chosen"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(state.current(), Some(&current));
    assert_eq!(state.switches(), 0);
    assert_eq!(state.last_switch_reason(), None);
    assert_eq!(
        state.switch_budget().count(Duration::from_secs(7)),
        0,
        "a refused failover must not spend the switch budget"
    );
}

#[test]
fn passive_failover_is_refused_when_the_switch_budget_is_exhausted() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        max_switches_per_domain_per_hour: 1,
        ..SelectionPolicy::default()
    };
    let first_strategy = StrategyId::new("a");
    let second_strategy = StrategyId::new("b");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b", "c"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_681,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(first_strategy.clone())
    );

    let failing_first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_682,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing_first,
            &domain,
            &first_strategy,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let switch = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_683,
    ));
    assert_eq!(
        controller.decide_at(&switch, Some(&domain), Duration::from_secs(4)),
        Decision::Apply(second_strategy.clone()),
        "the first failover is still inside the one-per-hour budget"
    );

    let failing_second = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_684,
    ));
    for second in 10..=12_u64 {
        controller.record_outcome(
            &failing_second,
            &domain,
            &second_strategy,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let exhausted = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 5),
        51_685,
    ));
    assert_eq!(
        controller.decide_at(&exhausted, Some(&domain), Duration::from_secs(13)),
        Decision::Direct,
        "the budget, not the healthy third candidate, decides"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(state.current(), Some(&second_strategy));
    assert_eq!(state.switches(), 1);
    assert_eq!(state.switch_budget().count(Duration::from_secs(13)), 1);
}

#[test]
fn passive_failover_does_not_switch_back_to_a_recovered_strategy() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let first_strategy = StrategyId::new("a");
    let second_strategy = StrategyId::new("b");
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_691,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(first_strategy.clone())
    );
    let failing = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_692,
    ));
    for second in 1..=3_u64 {
        controller.record_outcome(
            &failing,
            &domain,
            &first_strategy,
            HandshakeOutcome::Timeout,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let switch = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_693,
    ));
    assert_eq!(
        controller.decide_at(&switch, Some(&domain), Duration::from_secs(10)),
        Decision::Apply(second_strategy.clone())
    );

    // The old strategy's cooldown is over at t=63s, but nothing promotes it
    // back: the candidate is healthy and passive failover only reacts to an
    // open breaker of the *current* strategy.
    let recovered = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 4),
        51_694,
    ));
    assert_eq!(
        controller.decide_at(&recovered, Some(&domain), Duration::from_secs(100)),
        Decision::Apply(second_strategy.clone()),
        "recovery of the previous strategy is not a switch-back signal"
    );
    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(state.current(), Some(&second_strategy));
    assert_eq!(state.switches(), 1);
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerFailover)
    );
    let previous = state.breaker(&first_strategy).expect("old breaker");
    assert!(
        !previous.state().blocks(Duration::from_secs(100)),
        "the old strategy is past its cooldown, yet traffic stays on the candidate"
    );
}

#[test]
fn replacing_policy_repairs_or_removes_domains_without_candidates() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let runtime = Arc::new(SelectionRuntime::new());
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let mut controller = SelectorController::with_runtime(
        SelectionPolicy::default(),
        candidates(&domain, &["a", "b"]),
        Arc::clone(&runtime),
    );
    controller.set_auto_switch(true);

    let first = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_621,
    ));
    assert_eq!(
        controller.decide_at(&first, Some(&domain), Duration::ZERO),
        Decision::Apply(current)
    );
    let evidence = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_622,
    ));
    for second in 1..=8_u64 {
        controller.record_outcome(
            &evidence,
            &domain,
            &candidate,
            HandshakeOutcome::Success,
            Duration::from_millis(1),
            Duration::from_secs(second),
        );
    }
    let switch = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 3),
        51_623,
    ));
    assert_eq!(
        controller.decide_at(&switch, Some(&domain), Duration::from_secs(61)),
        Decision::Apply(candidate.clone())
    );

    let replacement = StrategyId::new("c");
    controller.replace_policy(
        SelectionPolicy::default(),
        candidates(&domain, &["c"]),
        Duration::from_secs(62),
    );
    let state = controller.domain_state(&domain).expect("repaired domain");
    assert_eq!(state.current(), Some(&replacement));
    assert_eq!(
        state.last_switch_reason(),
        None,
        "candidate repair is explicit policy, not an adaptive switch"
    );
    let status = runtime.status();
    assert_eq!(
        status.domains[0].active_strategy,
        Some(replacement),
        "replace_policy publishes the repaired active strategy"
    );
    assert_eq!(status.domains[0].last_switch_reason, None);

    controller.replace_policy(
        SelectionPolicy::default(),
        BTreeMap::new(),
        Duration::from_secs(62),
    );
    assert!(
        controller.domain_state(&domain).is_none(),
        "a domain with no candidates is removed with its stale scores"
    );
    assert!(runtime.status().domains.is_empty());
}

#[test]
fn replacing_policy_uses_the_swap_time_instead_of_the_last_decision() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let policy = SelectionPolicy::default();
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a"]));
    let flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_641,
    ));
    assert_eq!(
        controller.decide_at(&flow, Some(&domain), Duration::from_secs(10)),
        Decision::Apply(StrategyId::new("a"))
    );
    assert_eq!(
        controller
            .domain_state(&domain)
            .expect("domain state")
            .last_seen(),
        Duration::from_secs(10)
    );

    // The swap happens long after the last packet decision. Using last_now here
    // would move last_seen backwards and restart dwell from the stale time.
    controller.replace_policy(
        policy,
        candidates(&domain, &["b"]),
        Duration::from_secs(100),
    );
    let state = controller.domain_state(&domain).expect("repaired domain");
    assert_eq!(state.current(), Some(&StrategyId::new("b")));
    assert_eq!(
        state.last_seen(),
        Duration::from_secs(100),
        "a policy swap must not move last_seen backwards to the last decision time"
    );
    assert_eq!(
        state.last_switch(),
        Duration::from_secs(100),
        "a repaired strategy starts dwell at the swap time, not at the last decision"
    );
}

#[test]
fn replacing_policy_preserves_the_auto_switch_gate() {
    let policy = SelectionPolicy::default();
    let mut controller = SelectorController::new(policy, BTreeMap::new());
    controller.set_auto_switch(true);
    controller.replace_policy(policy, BTreeMap::new(), Duration::ZERO);
    assert!(
        controller.auto_switch(),
        "a live policy swap must not disable the admin gate"
    );
    assert!(controller.selection_status().auto_switch);
    assert!(controller.status_generation() > 0);
}

#[test]
fn domain_probe_timeout_after_pin_release_does_not_count_globally() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = StrategyId::new("b");
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        pin_ttl: Duration::from_millis(1),
        breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let probe_flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_631,
    ));
    assert_eq!(
        controller.decide_at(&probe_flow, Some(&domain), Duration::ZERO),
        Decision::Probe(strategy.clone())
    );
    let ownership = controller.flow_probe_ownership(&probe_flow);
    assert!(ownership.domain_probe.is_some());

    // Another decision after pin TTL releases the probe pin before the
    // pipeline publishes the Timeout outcome.
    let other = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_632,
    ));
    let _ = controller.decide_at(&other, Some(&domain), Duration::from_millis(2));

    controller.record_outcome_with_probe(
        &probe_flow,
        &domain,
        &strategy,
        HandshakeOutcome::Timeout,
        Duration::from_millis(100),
        Duration::from_millis(2),
        ownership,
    );

    let state = controller.domain_state(&domain).expect("domain state");
    assert!(
        state
            .breaker(&strategy)
            .is_some_and(|breaker| breaker.state().blocks(Duration::from_millis(3))),
        "the failed domain probe still opens its strategy breaker"
    );
    assert_eq!(
        controller
            .global_breaker()
            .failures_in_window(Duration::from_millis(3)),
        0,
        "a domain probe must not count as global degradation after pin release"
    );
    assert!(controller.global_breaker().state().is_closed());
}

#[test]
fn passive_failover_times_out_silent_handshakes_and_fails_over() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = SharedClock::new();
    let metrics = FakeMetrics::new();
    let timeout = Duration::from_secs(3);
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let policy = SelectionPolicy {
        passive_failover: true,
        ..SelectionPolicy::default()
    };
    let syn = |port: u16| {
        with_source_port(
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            port,
        )
    };
    let hello =
        |port: u16| with_source_port(generate::tls_client_hello(generate::ALLOWED_HOST, 1), port);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_secs(120),
            handshake_outcome_timeout: Some(timeout),
            strategies: vec![
                Strategy::tls_record_split(current.clone(), 5).unwrap(),
                Strategy::tls_record_split(candidate.clone(), 5).unwrap(),
            ]
            .into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([
            syn(51_731),
            hello(51_731),
            syn(51_732),
            hello(51_732),
            syn(51_733),
            hello(51_733),
            syn(51_734),
            hello(51_734),
        ]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        policy,
        candidates(&domain, &["a", "b"]),
    ));

    for round in 1..=3_u64 {
        pipeline.run_next().expect("SYN");
        pipeline.run_next().expect("ClientHello");
        clock.advance_ms(3_000);
        pipeline.prune_pending_handshakes();
        assert_eq!(
            metrics.counter(HANDSHAKE_FAILURE_METRIC),
            round,
            "each silent flow records exactly one Timeout"
        );
    }
    let state = pipeline
        .controller()
        .domain_state(&domain)
        .expect("domain state");
    assert_eq!(
        state.breaker(&current).expect("breaker").state(),
        CircuitBreaker::Open(Duration::from_secs(69)),
        "three bounded Timeouts open the current strategy's breaker"
    );
    assert_eq!(state.current(), Some(&current));

    pipeline.run_next().expect("fourth SYN");
    pipeline.run_next().expect("fourth ClientHello");
    let state = pipeline
        .controller()
        .domain_state(&domain)
        .expect("domain state");
    assert_eq!(
        state.current(),
        Some(&candidate),
        "the next flow fails over instead of staying on the open strategy"
    );
    assert_eq!(state.switches(), 1);
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerFailover)
    );
    assert_eq!(
        metrics.counter(HANDSHAKE_FAILURE_METRIC),
        3,
        "the fourth flow has not timed out yet"
    );
}

#[test]
fn a_latched_tls_verdict_fails_over_on_the_next_flow() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = SharedClock::new();
    let metrics = FakeMetrics::new();
    let current = StrategyId::new("a");
    let candidate = StrategyId::new("b");
    let policy = SelectionPolicy {
        passive_failover: true,
        min_dwell: Duration::ZERO,
        breaker: BreakerConfig {
            failures: 2,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    // Two flows whose post-hello RST is 2 hops off the server path: the origin
    // stays Unknown and the second one latches the TLS verdict.
    let mut packets = Vec::new();
    for (index, port) in [51_801_u16, 51_802].into_iter().enumerate() {
        let offset = u32::try_from(index).expect("test index fits in u32");
        packets.push(with_source_port(
            generate::tcp_packet(generate::HTTPS_PORT, 10, TCP_FLAG_SYN, b""),
            port,
        ));
        packets.push(inbound_with_ttl(
            port,
            70 + offset,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            &[],
            61,
        ));
        packets.push(with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 11),
            port,
        ));
        packets.push(inbound_with_ttl(port, 80 + offset, TCP_FLAG_RST, &[], 63));
    }
    // The third flow is where the open breaker fails over.
    packets.push(with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 10, TCP_FLAG_SYN, b""),
        51_803,
    ));
    packets.push(with_source_port(
        generate::tls_client_hello(generate::ALLOWED_HOST, 11),
        51_803,
    ));
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_secs(120),
            strategies: vec![
                Strategy::tls_record_split(current.clone(), 5).unwrap(),
                Strategy::tls_record_split(candidate.clone(), 5).unwrap(),
            ]
            .into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        policy,
        candidates(&domain, &["a", "b"]),
    ));

    while pipeline.run_next().expect("packet") != PipelineStep::Shutdown {}

    let state = pipeline
        .controller()
        .domain_state(&domain)
        .expect("domain state");
    assert_eq!(
        state.switches(),
        1,
        "a latched TLS verdict plus an open breaker must switch once"
    );
    assert_eq!(state.current(), Some(&candidate));
    assert_eq!(
        state.last_switch_reason(),
        Some(SwitchReason::BreakerFailover)
    );
    // Tie the switch to the verdict path: a plain handshake failure would
    // open the breaker too, but would not latch a TLS verdict.
    assert!(
        metrics.counter("detect.tls_failing") >= 1,
        "the switch must follow a latched TLS verdict"
    );
}
#[test]
fn pipeline_domain_probe_timeout_after_pin_expiry_stays_local() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let clock = SharedClock::new();
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        pin_ttl: Duration::from_millis(1),
        breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        global_breaker: BreakerConfig {
            failures: 1,
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let first_port = 51_641;
    let syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
        first_port,
    );
    let hello = with_source_port(
        generate::tls_client_hello(generate::ALLOWED_HOST, 1),
        first_port,
    );
    let other_syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
        51_642,
    );
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_millis(10),
            strategies: vec![
                Strategy::tls_record_split(StrategyId::new("a"), 5).unwrap(),
                Strategy::tls_record_split(StrategyId::new("b"), 5).unwrap(),
            ]
            .into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, hello, other_syn]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));

    // The second flow's decision releases the first probe pin (pin TTL 1 ms)
    // long before the pipeline publishes its Timeout outcome (flow TTL 10 ms).
    clock.advance_ms(2);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    clock.advance_ms(9);
    pipeline.prune_pending_handshakes();

    assert_eq!(
        pipeline
            .controller()
            .global_breaker()
            .failures_in_window(Duration::from_millis(11)),
        0,
        "a planned domain probe must not become global degradation"
    );
    assert!(pipeline.controller().global_breaker().state().is_closed());
    assert!(
        pipeline
            .controller()
            .domain_state(&domain)
            .expect("domain state")
            .breaker(&StrategyId::new("b"))
            .is_some_and(|breaker| breaker.state().blocks(Duration::from_millis(12))),
        "the timed-out domain probe still trips its own strategy breaker"
    );
}

#[test]
fn stale_probe_outcome_is_idempotent_and_preserves_a_newer_probe() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = StrategyId::new("b");
    let policy = SelectionPolicy {
        min_dwell: Duration::ZERO,
        breaker: BreakerConfig {
            failures: 3,
            probe_timeout: Duration::from_millis(1),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    };
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a", "b"]));
    controller.set_auto_switch(true);

    let old_flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_651,
    ));
    assert!(matches!(
        controller.decide_at(&old_flow, Some(&domain), Duration::ZERO),
        Decision::Probe(_)
    ));
    let old = controller
        .flow_probe_ownership(&old_flow)
        .domain_probe
        .expect("the first domain probe has a token");

    // The next decision expires the old probe and issues a newer one.
    let new_flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 2),
        51_652,
    ));
    assert!(matches!(
        controller.decide_at(&new_flow, Some(&domain), Duration::from_millis(2)),
        Decision::Probe(_)
    ));
    let newer = controller
        .flow_probe_ownership(&new_flow)
        .domain_probe
        .expect("the second domain probe has a token");
    assert!(newer.generation > old.generation);

    // The late Timeout for the exhausted probe must not add a second breaker
    // failure or remove the newer probe token.
    controller.record_outcome_with_probe(
        &old_flow,
        &domain,
        &strategy,
        HandshakeOutcome::Timeout,
        Duration::from_millis(100),
        Duration::from_millis(2),
        FlowProbeOwnership {
            domain_probe: Some(old),
            global_probe: false,
        },
    );

    let state = controller.domain_state(&domain).expect("domain state");
    assert_eq!(
        state.last_probe_outcome(),
        ProbeOutcome::Timeout,
        "the expired probe, not the stale late outcome, is the last verdict"
    );
    let breaker = state.breaker(&strategy).expect("strategy breaker");
    assert_eq!(
        breaker.failures_in_window(Duration::from_millis(3)),
        1,
        "the expiry already recorded one failure; the late outcome must not record a second"
    );
    assert_eq!(
        controller
            .flow_probe_ownership(&new_flow)
            .domain_probe
            .map(|token| token.generation),
        Some(newer.generation),
        "a late old outcome must not delete or change the newer probe"
    );
}

#[test]
fn config_apply_does_not_create_domains_or_evict_an_active_pin() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let active = StrategyId::new("a");
    let policy = SelectionPolicy {
        domain_capacity: 1,
        ..SelectionPolicy::default()
    };
    let mut controller = SelectorController::new(policy, candidates(&domain, &["a"]));
    controller.set_auto_switch(true);

    let flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_661,
    ));
    assert_eq!(
        controller.decide_at(&flow, Some(&domain), Duration::ZERO),
        Decision::Apply(active.clone())
    );

    let mut replacement = candidates(&domain, &["a"]);
    for index in 0..200_u16 {
        let other = DomainName::parse(&format!("domain-{index}.example")).unwrap();
        replacement.insert(other, vec![StrategyId::new("a")]);
    }
    controller.replace_policy(policy, replacement, Duration::from_secs(1));

    assert_eq!(
        controller.pinned_strategy(&flow),
        Some(active.clone()),
        "an over-capacity config apply must not evict the active domain/pin"
    );
    let status = controller.selection_status();
    assert_eq!(status.domains.len(), 1, "new domains are created lazily");
    assert_eq!(status.domains[0].domain, domain);
}

#[test]
fn a_configured_domain_is_created_on_its_first_decision() {
    let first = DomainName::parse("first.example").unwrap();
    let second = DomainName::parse("second.example").unwrap();
    let policy = SelectionPolicy::default();
    let mut configured = BTreeMap::new();
    configured.insert(first.clone(), vec![StrategyId::new("a")]);
    configured.insert(second.clone(), vec![StrategyId::new("a")]);
    let mut controller = SelectorController::new(policy, BTreeMap::new());

    controller.replace_policy(policy, configured, Duration::ZERO);
    assert!(controller.domain_state(&first).is_none());
    assert!(controller.domain_state(&second).is_none());

    let flow = flow_of(&with_source_port(
        generate::http_get(generate::ALLOWED_HOST, 1),
        51_671,
    ));
    let _ = controller.decide_at(&flow, Some(&second), Duration::ZERO);
    assert!(controller.domain_state(&second).is_some());
}
