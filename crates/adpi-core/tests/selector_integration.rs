//! Интеграция Task 7 Selector с Task 8 Pipeline.

use std::collections::BTreeMap;
use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::selection::{SelectionPolicy, SelectorController};
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::Controller;
use adpi_model::{DomainName, StrategyId};
use adpi_strategies::Strategy;

#[path = "../../../tests/fixtures/generate.rs"]
#[allow(dead_code)]
mod generate;

#[test]
fn pipeline_uses_selector_controller() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let strategy = Strategy::tcp_split(StrategyId::new("split"), 5).unwrap();
    let mut candidates = BTreeMap::new();
    candidates.insert(domain, vec![StrategyId::new("split")]);
    let controller = SelectorController::new(SelectionPolicy::default(), candidates);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([generate::http_get(generate::ALLOWED_HOST, 1)]),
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
}

#[test]
fn selector_controller_pins_the_flow() {
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();
    let flow = generate::http_get(generate::ALLOWED_HOST, 1);
    let flow = adpi_packet::PacketView::parse(&flow.bytes, &flow.addr)
        .unwrap()
        .flow_key();
    let mut candidates = BTreeMap::new();
    candidates.insert(domain.clone(), vec![StrategyId::new("split")]);
    let mut controller = SelectorController::new(SelectionPolicy::default(), candidates);
    let first = controller.decide_at(&flow, Some(&domain), Duration::ZERO);
    let second = controller.decide_at(&flow, Some(&domain), Duration::from_millis(1));
    assert_eq!(first, second);
    assert!(controller.complete_handshake(&flow));
}
