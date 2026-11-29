//! Integration-тесты сквозного fail-open packet pipeline.

use std::collections::VecDeque;
use std::net::IpAddr;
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

struct ScriptedClock {
    times: std::cell::RefCell<VecDeque<Duration>>,
}

impl ScriptedClock {
    fn new(times: impl IntoIterator<Item = Duration>) -> Self {
        Self {
            times: std::cell::RefCell::new(times.into_iter().collect()),
        }
    }
}

impl adpi_core::Clock for ScriptedClock {
    fn now(&self) -> Duration {
        self.times
            .borrow_mut()
            .pop_front()
            .unwrap_or(Duration::ZERO)
    }

    fn wall_clock_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

struct FailAtSink {
    fail_at: usize,
    calls: usize,
    packets: Vec<PacketRecord>,
}

impl PacketSink for FailAtSink {
    type Error = ();

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.calls += 1;
        if self.calls == self.fail_at {
            return Err(());
        }
        self.packets.push(packet.clone());
        Ok(())
    }
}

#[test]
fn timeout_keeps_the_whole_flow_direct() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_budget: Duration::from_millis(5),
            ..config()
        },
        FakePacketSource::new([input.clone(), input]),
        FakePacketSink::new(),
        ScriptedClock::new([
            Duration::ZERO,
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(20),
        ]),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(pipeline.sink().len(), 2);
}

#[test]
fn resolver_cache_can_classify_a_flow_without_sni_or_host() {
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let mut resolver = InMemoryResolver::new();
    resolver.insert(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
    );
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}

#[test]
fn known_domain_with_direct_decision_is_forwarded() {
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
    .with_controller(adpi_core::pipeline::DirectController);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn probe_decision_applies_the_strategy() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(ProbeController);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}

#[test]
fn flow_overflow_and_unknown_strategy_fail_open() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut overflow = Pipeline::new(
        PipelineConfig {
            flow_capacity: 0,
            ..config()
        },
        FakePacketSource::new([input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });
    assert_eq!(
        overflow.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );

    let mut unknown = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(UnknownStrategyController);
    assert_eq!(
        unknown.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
}

#[test]
fn partial_transform_send_does_not_resend_the_original() {
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FailAtSink {
            fail_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    assert!(matches!(pipeline.run_next(), Err(PipelineError::Sink(_))));
    assert_eq!(pipeline.sink().packets.len(), 1);
}

struct ProbeController;

impl Controller for ProbeController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Probe(StrategyId::new("split"))
    }

    fn observe(&self, _event: &AuditEvent) {}
}

struct UnknownStrategyController;

impl Controller for UnknownStrategyController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Apply(StrategyId::new("missing"))
    }

    fn observe(&self, _event: &AuditEvent) {}
}

#[test]
fn resolver_does_not_preempt_later_sni_or_host() {
    let syn = generate::tcp_packet(80, 1, 0x02, b"");
    let request = generate::http_get(generate::ALLOWED_HOST, 2);
    let mut resolver = InMemoryResolver::new();
    resolver.insert(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
    );
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, request]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(AllowController {
        strategy: StrategyId::new("split"),
    });

    match pipeline.run_next().unwrap() {
        PipelineStep::Forwarded(_) => {}
        PipelineStep::Injected(plan) => assert!(plan.is_fail_open()),
        PipelineStep::Shutdown => panic!("SYN must be processed"),
    }
    match pipeline.run_next().unwrap() {
        PipelineStep::Injected(plan) => assert_eq!(plan.outputs.len(), 2),
        other => panic!("expected HTTP request transform, got {other:?}"),
    }
}
