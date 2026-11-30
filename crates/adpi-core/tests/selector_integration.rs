//! Интеграция Task 7 Selector с Task 8 Pipeline.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_DIRECT, METRIC_FAIL_OPEN,
    METRIC_FAIL_OPEN_TRANSFORM, METRIC_FLOW_REUSE, METRIC_INJECTED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::selection::{SelectionPolicy, SelectorController};
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::{Clock, Controller};
use adpi_model::{Decision, DomainName, StrategyId};
use adpi_packet::PacketView;
use adpi_strategies::Strategy;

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
    packet.bytes[20..22].copy_from_slice(&port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(&mut packet.bytes).unwrap();
    adpi_packet::fix_tcp_checksum(&mut packet.bytes).unwrap();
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
    syn.bytes[20..22].copy_from_slice(&source_port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(&mut syn.bytes).unwrap();
    adpi_packet::fix_tcp_checksum(&mut syn.bytes).unwrap();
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
        strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 5).unwrap()],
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

    pipeline
        .controller_mut()
        .replace_policy(SelectionPolicy::default(), candidates(&domain, &["other"]));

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
            strategies: vec![strategy],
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
