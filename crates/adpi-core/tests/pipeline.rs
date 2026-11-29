//! Integration-тесты сквозного fail-open packet pipeline.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineError, PipelineStep, SinkDelivery};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Controller, DomainResolver, PacketSink};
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
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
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
    match pipeline.run_next().expect("packet is processed") {
        PipelineStep::Injected(plan) => {
            assert_eq!(plan.original, input);
            assert_eq!(plan.outputs.len(), 2);
            assert!(plan.fake_packets.is_empty());
        }
        other => panic!("expected injected plan, got {other:?}"),
    }
    assert_eq!(pipeline.sink().len(), 3);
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
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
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

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        pipeline.run_next().expect("sink failure falls back"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().packets, vec![syn, expected]);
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
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let mut resolver = InMemoryResolver::new();
    resolver.insert(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
    );
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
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
        PipelineStep::Forwarded(_)
    ));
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
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(ProbeController);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}
struct RecordingController {
    strategy: StrategyId,
    events: RefCell<Vec<AuditEvent>>,
}

impl Default for RecordingController {
    fn default() -> Self {
        Self {
            strategy: StrategyId::new("split"),
            events: RefCell::new(Vec::new()),
        }
    }
}

impl Controller for RecordingController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain.is_some() {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }
}

struct PanicPolicyController;

impl Controller for PanicPolicyController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn decide_at(
        &mut self,
        _flow: &FlowKey,
        _domain: Option<&DomainName>,
        _now: Duration,
    ) -> Decision {
        panic!("policy failure")
    }

    fn observe(&self, _event: &AuditEvent) {}
}

struct PanicObserverController;

impl Controller for PanicObserverController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Apply(StrategyId::new("split"))
    }

    fn observe(&self, _event: &AuditEvent) {
        panic!("audit failure")
    }
}

struct PanicMetrics;

impl adpi_core::Metrics for PanicMetrics {
    fn increment(&self, _metric: &str, _delta: u64) {
        panic!("metrics failure")
    }

    fn observe(&self, _metric: &str, _value: Duration) {}
}

#[test]
fn fail_open_plan_is_forwarded_without_pin_or_applied_audit() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let controller = RecordingController {
        strategy: strategy.id.clone(),
        ..RecordingController::default()
    };
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
    assert!(pipeline.controller().events.borrow()[0]
        .reason
        .as_deref()
        .is_some_and(|reason| reason == "transform_fail_open"));
    assert!(pipeline
        .controller()
        .events
        .borrow()
        .iter()
        .all(|event| event.reason.as_deref() != Some("strategy_applied")));
}

#[test]
fn audit_records_strategy_applied_only_after_success() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let controller = RecordingController::default();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let events = pipeline.controller().events.borrow();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some("strategy_applied"));
}

#[test]
fn audit_records_fail_open_after_first_output_failure() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let controller = RecordingController::default();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FailAtSink {
            fail_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    let events = pipeline.controller().events.borrow();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some("transform_fail_open"));
}

#[test]
fn partial_sink_error_reports_delivery_state() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FailAtSink {
            fail_at: 3,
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

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::Partial(1),
            ..
        })
    ));
}

#[test]
fn tls_client_hello_is_transformed_end_to_end() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: strategy.id,
    });

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(pipeline.sink().len(), 3);
}

#[test]
fn fake_packets_are_sent_before_real_outputs() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::fake_tls(
        StrategyId::new("fake"),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
        3,
    )
    .unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: strategy.id,
    });

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let sent = pipeline.sink().sent();
    assert!(sent[1].addr.impostor, "fake packet must be sent first");
    assert!(!sent[2].addr.impostor, "real output must follow fake");
}

#[test]
fn duplicate_tls_segment_is_forwarded_without_second_mutation() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(AllowController {
        strategy: strategy.id,
    });

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(pipeline.sink().len(), 4);
}

#[test]
fn reordered_tls_tail_is_classified_and_fails_open_once() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let parts = generate::tcp_segments(&payload, 443, 1, 20);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()],
            ..PipelineConfig::default()
        },
        FakePacketSource::new([
            syn,
            parts[0].clone(),
            parts[2].clone(),
            parts[1].clone(),
            parts[3].clone(),
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(RecordingController {
        strategy: strategy.id.clone(),
        ..RecordingController::default()
    });

    for _ in 0..4 {
        assert!(matches!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(_)
        ));
    }
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(pipeline.controller().events.borrow().len(), 1);
    assert_eq!(
        pipeline.controller().events.borrow()[0].reason.as_deref(),
        Some("transform_fail_open")
    );
    assert_eq!(pipeline.sink().len(), 5);
}

#[test]
fn panicking_metrics_do_not_drop_the_packet() {
    let input = generate::not_ip();
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        PanicMetrics,
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
    assert_eq!(pipeline.sink().len(), 1);
}

#[test]
fn panicking_policy_fails_open_to_original() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicPolicyController);

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
}

#[test]
fn panicking_observer_does_not_break_injection() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicObserverController);

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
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
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FailAtSink {
            fail_at: 3,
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

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::Partial(1),
            ..
        })
    ));
    assert_eq!(pipeline.sink().packets.len(), 2);
}

/// Resolver с управляемым ответом и счётчиком обращений.
///
/// Счётчик показывает, спрашивал ли pipeline кэш вообще: если by_ip не
/// вызывался, домен пришёл из SNI или Host, а не из resolver.
struct CountingResolver {
    domain: DomainName,
    enabled: Rc<Cell<bool>>,
    calls: Rc<Cell<usize>>,
}

impl DomainResolver for CountingResolver {
    fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
        self.calls.set(self.calls.get() + 1);
        if self.enabled.get() {
            Some(self.domain.clone())
        } else {
            None
        }
    }
}

fn counting_resolver(
    domain: &str,
    enabled: bool,
) -> (CountingResolver, Rc<Cell<bool>>, Rc<Cell<usize>>) {
    let enabled = Rc::new(Cell::new(enabled));
    let calls = Rc::new(Cell::new(0));
    let resolver = CountingResolver {
        domain: DomainName::parse(domain).unwrap(),
        enabled: Rc::clone(&enabled),
        calls: Rc::clone(&calls),
    };
    (resolver, enabled, calls)
}

#[test]
fn resolver_does_not_preempt_later_sni_or_host() {
    let request = generate::http_request_payload(generate::ALLOWED_HOST);
    let segments = generate::tcp_segments(&request, generate::HTTP_PORT, 2, 13);
    assert_eq!(
        segments.len(),
        3,
        "the request is spread over three segments"
    );
    let (resolver, _, calls) = counting_resolver("cdn.example", true);
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(RecordingController::default());

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    for index in 0..3 {
        assert!(
            matches!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(_)),
            "segment {index} alone cannot be transformed and must fail open"
        );
    }

    let events = pipeline.controller().events.borrow();
    assert_eq!(
        events.len(),
        1,
        "the reassembled Host classifies the flow once"
    );
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some(generate::ALLOWED_HOST),
        "Host must beat the resolver cache for the same IP"
    );
    assert_eq!(
        calls.get(),
        0,
        "resolver must not preempt a request that is still being reassembled"
    );
}

#[test]
fn segmented_client_hello_keeps_sni_over_resolver_for_the_same_ip() {
    let hello = generate::tls_client_hello_payload("real.example");
    let segments = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 25);
    assert_eq!(
        segments.len(),
        3,
        "the ClientHello is spread over three segments"
    );
    let (resolver, _, calls) = counting_resolver("cdn.example", true);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(RecordingController::default());

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    for index in 0..3 {
        assert!(
            matches!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(_)),
            "segment {index} alone is not a complete ClientHello and must fail open"
        );
    }

    let events = pipeline.controller().events.borrow();
    assert_eq!(
        events.len(),
        1,
        "the reassembled SNI classifies the flow once"
    );
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some("real.example"),
        "SNI must beat the resolver cache for the same IP"
    );
    assert_eq!(
        calls.get(),
        0,
        "resolver must not preempt a ClientHello that is still being reassembled"
    );
}

#[test]
fn segmented_client_hello_keeps_sni_without_resolver_cache() {
    let hello = generate::tls_client_hello_payload("real.example");
    let segments = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 25);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(RecordingController::default());

    for index in 0..4 {
        assert!(
            matches!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(_)),
            "segment {index} alone cannot be transformed and must fail open"
        );
    }

    let events = pipeline.controller().events.borrow();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some("real.example")
    );
}

#[test]
fn resolver_filled_mid_stream_does_not_classify_later_segments() {
    let (resolver, enabled, calls) = counting_resolver("cdn.example", false);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 100, 0x02, b"");
    let application_data = [0x17, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    let first = generate::tcp_packet(generate::HTTPS_PORT, 101, 0x18, &application_data);
    let second = generate::tcp_packet(generate::HTTPS_PORT, 114, 0x18, &[0xaa; 16]);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, first, second.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(RecordingController::default());

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        calls.get(),
        1,
        "only the first data segment may consult the resolver"
    );

    enabled.set(true);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second),
        "a resolver entry that appeared mid-stream must not mutate the flow"
    );
    assert_eq!(
        calls.get(),
        1,
        "later segments must not consult the resolver"
    );
    let events = pipeline.controller().events.borrow();
    assert!(
        events.is_empty(),
        "no decision, transform or fail-open audit may fire from a later segment: {events:?}"
    );
    assert_eq!(pipeline.sink().len(), 3);
}
