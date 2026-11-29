//! Property-тест: произвольный пакет никогда не превращается в drop.

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::Controller;
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_strategies::Strategy;
use proptest::prelude::*;

struct ApplyController;

impl Controller for ApplyController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Apply(StrategyId::new("split"))
    }

    fn observe(&self, _event: &AuditEvent) {}
}

proptest! {
    #[test]
    fn arbitrary_packets_are_never_dropped(
        bytes in proptest::collection::vec(any::<u8>(), 0..128)
    ) {
        let input = PacketRecord::new(bytes, PacketAddr::outbound());
        let expected = input.clone();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 5).unwrap()],
                ..PipelineConfig::default()
            },
            FakePacketSource::new([input]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplyController);

        match pipeline.run_next().expect("pipeline handles arbitrary bytes") {
            PipelineStep::Forwarded(packet) => prop_assert_eq!(packet, expected),
            PipelineStep::Injected(plan) => {
                prop_assert_eq!(plan.original, expected);
                prop_assert!(!plan.outputs.is_empty());
                prop_assert!(!pipeline.sink().is_empty());
            }
            PipelineStep::Shutdown => prop_assert!(false, "one packet must be processed"),
        }
    }
}
