//! Integration-тесты сквозного fail-open packet pipeline.

use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineError, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Controller, PacketSink};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketRecord, StrategyId};
use adpi_strategies::Strategy;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

struct AllowController {
    strategy: StrategyId,
}

impl Controller for AllowController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain.is_some() {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &AuditEvent) {}
}

struct QuarantineController;

impl Controller for QuarantineController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Quarantine(Duration::from_secs(60))
    }

    fn observe(&self, _event: &AuditEvent) {}
}

struct FailOnceSink {
    packets: Vec<PacketRecord>,
    failed: bool,
}

impl PacketSink for FailOnceSink {
    type Error = ();

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        if !self.failed {
            self.failed = true;
            return Err(());
        }
        self.packets.push(packet.clone());
        Ok(())
    }
}

fn split_strategy() -> Strategy {
    Strategy::tcp_split(StrategyId::new("split"), 5).expect("valid split profile")
}

fn config() -> PipelineConfig {
    PipelineConfig {
        strategies: vec![split_strategy()],
        ..PipelineConfig::default()
    }
}

#[test]
fn unknown_domain_is_forwarded_unchanged() {
    let input = generate::http_get(generate::UNKNOWN_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("packet is processed"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn known_domain_applies_the_selected_strategy() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    match pipeline.run_next().expect("packet is processed") {
        PipelineStep::Injected(plan) => {
            assert_eq!(plan.original, input);
            assert_eq!(plan.outputs.len(), 2);
            assert!(plan.fake_packets.is_empty());
        }
        other => panic!("expected injected plan, got {other:?}"),
    }
    assert_eq!(pipeline.sink().len(), 2);
}

#[test]
fn malformed_packet_is_forwarded_unchanged() {
    let input = generate::not_ip();
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("malformed packet fails open"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn maintenance_mode_forces_direct() {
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
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });
    pipeline.pause();

    assert_eq!(
        pipeline.run_next().expect("paused pipeline forwards"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn quarantine_decision_forces_direct() {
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
    .with_controller(QuarantineController);

    assert_eq!(
        pipeline.run_next().expect("quarantined flow forwards"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn zero_time_budget_forces_direct() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_budget: Duration::ZERO,
            ..config()
        },
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    assert_eq!(
        pipeline.run_next().expect("timeout fails open"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn failed_transform_send_falls_back_to_original() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FailOnceSink {
            packets: Vec::new(),
            failed: false,
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    assert_eq!(
        pipeline.run_next().expect("sink failure falls back"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().packets, vec![expected]);
}

#[test]
fn source_failure_is_reported_without_inventing_a_packet() {
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::failing_after(Vec::new(), 0),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert!(matches!(pipeline.run_next(), Err(PipelineError::Source(_))));
    assert!(pipeline.sink().is_empty());
}

#[test]
fn shutdown_stops_reading_the_source() {
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([generate::http_get(generate::ALLOWED_HOST, 1)]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    pipeline.shutdown();

    assert_eq!(
        pipeline.run_next().expect("shutdown is clean"),
        PipelineStep::Shutdown
    );
    assert!(pipeline.sink().is_empty());
}
