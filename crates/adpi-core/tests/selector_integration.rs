//! Интеграция Task 7 Selector с Task 8 Pipeline.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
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
fn pipeline_uses_selector_controller() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let controller =
        SelectorController::new(SelectionPolicy::default(), candidates(&domain, &["split"]));
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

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
    let first = generate::http_get(generate::ALLOWED_HOST, 1);
    let retransmission = first.clone();
    let flow = flow_of(&first);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([first, retransmission]),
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
fn source_end_releases_all_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    pipeline.run_next().unwrap();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Shutdown);
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn pruning_expired_handshakes_releases_pins() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let clock = SharedClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::from_millis(1),
            ..config()
        },
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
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
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    pipeline.run_next().unwrap();
    assert!(pipeline.controller().pinned_strategy(&flow).is_some());
    pipeline
        .controller_mut()
        .set_candidates(candidates(&domain, &["other"]));
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}

#[test]
fn pipeline_records_feedback_and_updates_candidates() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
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
    let input = generate::http_get(generate::UNKNOWN_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["split"]),
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );

    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &[]),
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
}

#[test]
fn unknown_strategy_releases_the_pin() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = flow_of(&input);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates(&domain, &["missing"]),
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
    assert!(pipeline.controller().pinned_strategy(&flow).is_none());
}
