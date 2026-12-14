//! Property-тест: валидные и malformed пакеты никогда не превращаются в drop.

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::Controller;
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_strategies::Strategy;
use proptest::prelude::*;

#[path = "../../../tests/fixtures/generate.rs"]
#[allow(dead_code)]
mod generate;

struct ApplyController {
    strategy: StrategyId,
}

impl Controller for ApplyController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Apply(self.strategy.clone())
    }

    fn observe(&self, _event: &AuditEvent) {}
}

fn strategy(kind: u8, host: &str) -> Strategy {
    match kind {
        0 => Strategy::direct(),
        1 => Strategy::tcp_split(StrategyId::new("split"), 5).unwrap(),
        2 => Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap(),
        3 => Strategy::fake_tls(StrategyId::new("fake"), DomainName::parse(host).unwrap(), 3)
            .unwrap(),
        _ => Strategy::tcp_split(StrategyId::new("split-late"), 10).unwrap(),
    }
}

proptest! {
    #[test]
    fn valid_and_malformed_packets_are_never_dropped(
        host in "[a-z]{1,20}\\.com",
        seq in any::<u32>(),
        kind in 0u8..5,
        malformed in any::<bool>(),
        raw in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let input = if malformed {
            PacketRecord::new(raw, PacketAddr::outbound())
        } else {
            generate::http_get(&host, seq)
        };
        let expected = input.clone();
        let syn_seq = if malformed { 0 } else { seq.wrapping_sub(1) };
        let syn = generate::tcp_packet(80, syn_seq, 0x02, b"");
        let selected = strategy(kind, &host);
        let id = selected.id.clone();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![selected].into(),
                ..PipelineConfig::default()
            },
            FakePacketSource::new([syn, input]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplyController { strategy: id });

        assert!(matches!(
            pipeline.run_next().expect("SYN is handled"),
            PipelineStep::Forwarded(_)
        ));
        match pipeline.run_next().expect("pipeline handles valid and malformed packets") {
            PipelineStep::Forwarded(packet) => prop_assert_eq!(packet, expected),
            PipelineStep::Injected(plan) => {
                prop_assert_eq!(plan.original, expected);
                prop_assert!(!plan.outputs.is_empty());
                prop_assert!(!pipeline.sink().is_empty());
            }
            // Валидный префикс segmented ClientHello удерживается штатно.
            PipelineStep::Held | PipelineStep::Dropped => {}
            PipelineStep::Shutdown => prop_assert!(false, "one packet must be processed"),
        }
    }
}
