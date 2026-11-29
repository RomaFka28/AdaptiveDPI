//! Object-safety and behaviour tests for the pure core ports.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::time::Duration;

use adpi_core::{
    Clock, ConfigStore, Controller, DomainResolver, Metrics, PacketSink, PacketSource,
};
use adpi_model::{
    AuditCategory, AuditEvent, ConfigVersion, Decision, DomainName, FlowKey, PacketAddr,
    PacketRecord, Protocol, StrategyId,
};

#[derive(Debug)]
struct TestError;

impl std::fmt::Display for TestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test error")
    }
}

impl std::error::Error for TestError {}

struct FakeSource {
    packets: Vec<PacketRecord>,
}

impl PacketSource for FakeSource {
    type Error = TestError;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        if self.packets.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.packets.remove(0)))
        }
    }
}

struct FakeSink {
    sent: Rc<RefCell<Vec<PacketRecord>>>,
}

impl PacketSink for FakeSink {
    type Error = TestError;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.sent.borrow_mut().push(packet.clone());
        Ok(())
    }
}

#[test]
fn packet_ports_are_object_safe_and_transfer_records() {
    let record = PacketRecord::new(vec![0x45, 0x00, 0x00, 0x14], PacketAddr::outbound());
    let mut source: Box<dyn PacketSource<Error = TestError>> = Box::new(FakeSource {
        packets: vec![record.clone()],
    });

    assert_eq!(source.recv().unwrap(), Some(record.clone()));
    assert_eq!(source.recv().unwrap(), None);

    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut sink: Box<dyn PacketSink<Error = TestError>> = Box::new(FakeSink {
        sent: Rc::clone(&sent),
    });
    sink.send(&record).unwrap();

    assert_eq!(sent.borrow().as_slice(), std::slice::from_ref(&record));
}

struct FakeClock {
    monotonic: Duration,
    epoch_ms: u64,
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        self.monotonic
    }

    fn wall_clock_ms(&self) -> u64 {
        self.epoch_ms
    }
}

#[test]
fn clock_separates_monotonic_time_from_epoch_milliseconds() {
    let clock = FakeClock {
        monotonic: Duration::from_millis(1_500),
        epoch_ms: 1_700_000_000_000,
    };
    let dynamic: &dyn Clock = &clock;

    assert_eq!(dynamic.now(), Duration::from_millis(1_500));
    assert_eq!(dynamic.wall_clock_ms(), 1_700_000_000_000);
    assert_ne!(
        u64::try_from(dynamic.now().as_millis()).unwrap(),
        dynamic.wall_clock_ms()
    );
}

#[derive(Default)]
struct FakeMetrics {
    counters: RefCell<Vec<(String, u64)>>,
    observations: RefCell<Vec<(String, Duration)>>,
}

impl Metrics for FakeMetrics {
    fn increment(&self, metric: &str, delta: u64) {
        self.counters.borrow_mut().push((metric.to_owned(), delta));
    }

    fn observe(&self, metric: &str, value: Duration) {
        self.observations
            .borrow_mut()
            .push((metric.to_owned(), value));
    }
}

#[test]
fn metrics_accept_counters_and_durations() {
    let metrics = FakeMetrics::default();
    let dynamic: &dyn Metrics = &metrics;

    dynamic.increment("packets_seen", 1);
    dynamic.observe("decision_latency", Duration::from_micros(40));

    assert_eq!(
        metrics.counters.borrow().as_slice(),
        &[("packets_seen".to_owned(), 1)]
    );
    assert_eq!(
        metrics.observations.borrow().as_slice(),
        &[("decision_latency".to_owned(), Duration::from_micros(40))]
    );
}

struct FakeResolver;

impl DomainResolver for FakeResolver {
    fn by_ip(&self, ip: IpAddr) -> Option<DomainName> {
        if ip == IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)) {
            DomainName::parse("example.com").ok()
        } else {
            None
        }
    }
}

#[test]
fn domain_resolver_maps_ips_to_canonical_domains() {
    let resolver = FakeResolver;
    let dynamic: &dyn DomainResolver = &resolver;

    assert_eq!(
        dynamic
            .by_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            .unwrap()
            .as_str(),
        "example.com"
    );
    assert!(dynamic
        .by_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        .is_none());
}

struct FakeStore(ConfigVersion);

impl ConfigStore for FakeStore {
    fn current_version(&self) -> ConfigVersion {
        self.0
    }
}

#[test]
fn config_store_exposes_current_version() {
    let store = FakeStore(ConfigVersion::new(3));
    let dynamic: &dyn ConfigStore = &store;

    assert_eq!(dynamic.current_version(), ConfigVersion::new(3));
}

struct FakeController {
    events: RefCell<Vec<AuditEvent>>,
}

impl Controller for FakeController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        match domain {
            Some(domain) if domain.as_str() == "example.com" => {
                Decision::Apply(StrategyId::new("tcp_split"))
            }
            _ => Decision::Direct,
        }
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }
}

#[test]
fn controller_decides_by_domain_and_records_audit_events() {
    let controller = FakeController {
        events: RefCell::new(Vec::new()),
    };
    let dynamic: &dyn Controller = &controller;
    let flow = FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        51_515,
        443,
        Protocol::Tcp,
    );
    let known = DomainName::parse("Example.COM").unwrap();

    assert_eq!(
        dynamic.decide(&flow, Some(&known)),
        Decision::Apply(StrategyId::new("tcp_split"))
    );
    assert_eq!(dynamic.decide(&flow, None), Decision::Direct);

    let event = AuditEvent::new(42, AuditCategory::Decision)
        .with_flow(flow)
        .with_reason("domain matched allowlist");
    dynamic.observe(&event);
    assert_eq!(controller.events.borrow().as_slice(), &[event]);
    assert_eq!(
        controller.events.borrow()[0].reason.as_deref(),
        Some("domain matched allowlist")
    );
}
