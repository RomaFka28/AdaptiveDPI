//! Contract tests for the in-memory DNS cache and its resolver view.
//!
//! The cache only stores what the packet pipeline (or the control plane)
//! observed. It never sends a DNS query, so these tests are fully offline and
//! deterministic. Wall-clock values are supplied by the test, never read from
//! the machine clock.

use std::net::IpAddr;

use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Controller, DomainResolver};
use adpi_core::{Clock, Pipeline, PipelineConfig, PipelineStep};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, StrategyId};
use adpi_strategies::Strategy;
use adpi_win::dns_cache::{
    DnsCache, SharedDnsCache, DEFAULT_CAPACITY, DEFAULT_TTL_MS, MAX_OBSERVATION_TTL_MS,
};

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, last])
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("valid domain")
}

/// The wall-clock instant a fresh `FakeClock` starts at.
fn fake_now() -> u64 {
    FakeClock::new().wall_clock_ms()
}

#[test]
fn remembers_a_mapping_inside_the_ttl() {
    let mut cache = DnsCache::new(DEFAULT_TTL_MS);
    cache.insert(ip(1), domain("example.com"), 1_000);

    assert_eq!(cache.lookup(ip(1), 1_000), Some(&domain("example.com")));
    assert_eq!(cache.len(), 1);
}

#[test]
fn expires_at_the_ttl_boundary() {
    let mut cache = DnsCache::new(60_000);
    cache.insert(ip(2), domain("example.com"), 1_000);

    assert!(cache.lookup(ip(2), 60_999).is_some());
    assert!(cache.lookup(ip(2), 61_000).is_none());
    assert_eq!(cache.len(), 1, "lookup does not evict");
}

#[test]
fn a_new_observation_replaces_the_previous_mapping() {
    let mut cache = DnsCache::new(60_000);
    cache.insert(ip(3), domain("old.example"), 0);
    cache.insert(ip(3), domain("new.example"), 10);

    assert_eq!(cache.lookup(ip(3), 20), Some(&domain("new.example")));
    assert_eq!(cache.len(), 1);
}

#[test]
fn purge_removes_only_expired_entries() {
    let mut cache = DnsCache::new(1_000);
    cache.insert(ip(4), domain("short.example"), 0);
    cache.insert(ip(5), domain("fresh.example"), 900);

    assert_eq!(cache.purge(1_000), 1);
    assert_eq!(cache.len(), 1);
    assert!(cache.lookup(ip(4), 1_000).is_none());
    assert!(cache.lookup(ip(5), 1_000).is_some());
}

#[test]
fn zero_ttl_entries_are_immediately_stale() {
    let mut cache = DnsCache::new(0);
    cache.insert(ip(6), domain("volatile.example"), 5_000);

    assert!(cache.lookup(ip(6), 5_000).is_none());
}

#[test]
fn clear_resets_the_cache() {
    let mut cache = DnsCache::new(DEFAULT_TTL_MS);
    cache.insert(ip(7), domain("example.com"), 0);
    cache.clear();

    assert!(cache.is_empty());
}

#[test]
fn per_entry_ttl_overrides_the_cache_default() {
    let mut cache = DnsCache::new(600_000);
    cache.insert_with_ttl(ip(8), domain("short.example"), 1_000, 0);
    cache.insert(ip(9), domain("default.example"), 0);

    assert!(cache.lookup(ip(8), 999).is_some());
    assert!(cache.lookup(ip(8), 1_000).is_none());
    assert!(
        cache.lookup(ip(9), 599_999).is_some(),
        "the cache default still applies to observations without their own TTL"
    );
}

#[test]
fn observation_ttl_is_capped_at_the_safety_bound() {
    let mut cache = DnsCache::new(DEFAULT_TTL_MS);
    cache.insert_with_ttl(ip(10), domain("long.example"), u64::MAX, 0);

    assert!(
        cache.lookup(ip(10), MAX_OBSERVATION_TTL_MS - 1).is_some(),
        "an observation must stay usable just below the cap"
    );
    assert!(
        cache.lookup(ip(10), MAX_OBSERVATION_TTL_MS).is_none(),
        "a hostile multi-year TTL must not outlive the safety bound"
    );
}

#[test]
fn a_backwards_clock_makes_an_observation_unknown() {
    let mut cache = DnsCache::new(DEFAULT_TTL_MS);
    cache.insert(ip(11), domain("example.com"), 1_000);

    assert!(
        cache.lookup(ip(11), 999).is_none(),
        "freshness is unknown when the wall clock moved backwards; fail closed"
    );
}

#[test]
fn a_negative_lookup_is_unknown_not_a_placeholder_domain() {
    let cache = DnsCache::new(DEFAULT_TTL_MS);

    let dynamic: &dyn DomainResolver = &cache;
    assert_eq!(dynamic.by_ip(ip(12)), None);
    assert_eq!(dynamic.by_ip_at(ip(12), 0), None);
}

#[test]
fn resolver_without_an_observation_time_answers_unknown() {
    let mut cache = DnsCache::new(DEFAULT_TTL_MS);
    cache.insert(ip(13), domain("example.com"), 0);

    let dynamic: &dyn DomainResolver = &cache;
    assert_eq!(
        dynamic.by_ip(ip(13)),
        None,
        "without a time the freshness of an entry is unknown, so no answer is safe"
    );
    assert_eq!(dynamic.by_ip_at(ip(13), 1), Some(domain("example.com")));
}

#[test]
fn capacity_is_bounded_and_evicts_the_oldest_observation() {
    let mut cache = DnsCache::with_capacity(DEFAULT_TTL_MS, 2);
    cache.insert(ip(14), domain("one.example"), 0);
    cache.insert(ip(15), domain("two.example"), 10);
    cache.insert(ip(16), domain("three.example"), 20);

    assert_eq!(cache.len(), 2, "the observation cache must stay bounded");
    assert_eq!(cache.capacity(), 2);
    assert!(
        cache.lookup(ip(14), 20).is_none(),
        "the oldest observation must be evicted first"
    );
    assert!(cache.lookup(ip(15), 20).is_some());
    assert!(cache.lookup(ip(16), 20).is_some());
}

#[test]
fn shared_cache_publishes_and_expires_observations() {
    let cache = SharedDnsCache::new(DEFAULT_TTL_MS);
    assert!(cache.observe(ip(17), domain("example.com"), 1_000, 5_000));
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.lookup(ip(17), 5_999), Some(domain("example.com")));
    assert_eq!(cache.lookup(ip(17), 6_000), None);

    let dynamic: &dyn DomainResolver = &cache;
    assert_eq!(dynamic.by_ip_at(ip(17), 5_500), Some(domain("example.com")));
    assert_eq!(dynamic.by_ip(ip(17)), None);
}

#[test]
fn zero_ttl_observations_are_not_stored() {
    let cache = SharedDnsCache::new(DEFAULT_TTL_MS);
    assert!(!cache.observe(ip(18), domain("volatile.example"), 0, 0));
    assert!(cache.is_empty(), "an already stale observation is useless");

    assert!(cache.observe(ip(19), domain("volatile.example"), 5_000, 0));
    assert_eq!(cache.len(), 1);
    assert!(cache.lookup(ip(18), 0).is_none());
}

#[test]
fn shared_cache_purge_and_clear_are_bounded() {
    let cache = SharedDnsCache::new(DEFAULT_TTL_MS);
    assert!(cache.observe(ip(20), domain("gone.example"), 1_000, 0));
    assert_eq!(cache.purge(1_000), 1);
    assert!(cache.is_empty());

    assert!(cache.observe(ip(21), domain("kept.example"), DEFAULT_TTL_MS, 0));
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.capacity(), DEFAULT_CAPACITY);
}

/// Controller that transforms only one allowlisted domain.
struct AllowController {
    allowed: DomainName,
    strategy: StrategyId,
}

impl Controller for AllowController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain == Some(&self.allowed) {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &AuditEvent) {}
}

/// Builds a pipeline whose only strategy is a TLS split and whose allowlist is
/// exactly `discord.com`.
fn pipeline(
    resolver: SharedDnsCache,
    packets: impl IntoIterator<Item = adpi_model::PacketRecord>,
) -> Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    SharedDnsCache,
    AllowController,
> {
    let strategy = StrategyId::new("split");
    Pipeline::new(
        PipelineConfig {
            strategies: vec![
                Strategy::tcp_split(strategy.clone(), 5).expect("valid split profile")
            ],
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(AllowController {
        allowed: domain("discord.com"),
        strategy,
    })
}

/// SYN + one HTTP request head without a Host header on the documentation
/// server address. The request is splittable, but it carries no domain, so
/// classification can only come from a DNS observation.
fn ip_only_flow() -> (adpi_model::PacketRecord, adpi_model::PacketRecord) {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let data = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    (syn, data)
}

fn observed_discord(ttl_ms: u64, now_ms: u64) -> SharedDnsCache {
    let cache = SharedDnsCache::new(DEFAULT_TTL_MS);
    assert!(cache.observe(
        IpAddr::V4(generate::SERVER_IP.into()),
        domain("discord.com"),
        ttl_ms,
        now_ms
    ));
    cache
}

#[test]
fn dns_observation_classifies_an_ip_only_flow() {
    let (syn, data) = ip_only_flow();
    let resolver = observed_discord(60_000, fake_now());
    eprintln!(
        "resolver len={} lookup={:?}",
        resolver.len(),
        resolver.lookup(IpAddr::V4(generate::SERVER_IP.into()), fake_now())
    );
    eprintln!(
        "classify={:?}",
        adpi_core::classify_by_ip_at(
            &resolver,
            IpAddr::V4(generate::SERVER_IP.into()),
            fake_now()
        )
    );
    let mut pipeline = pipeline(resolver, [syn, data]);

    let first = pipeline.run_next().unwrap();
    let second = pipeline.run_next().unwrap();
    assert!(
        matches!(second, PipelineStep::Injected(_)),
        "a fresh DNS observation is classification evidence for an IP-only flow; first={first:?} second={second:?} sent={}",
        pipeline.sink().len()
    );
}

#[test]
fn unresolved_ip_only_flow_stays_direct_byte_identical() {
    let (syn, data) = ip_only_flow();
    let expected = data.clone();
    let mut pipeline = pipeline(SharedDnsCache::new(DEFAULT_TTL_MS), [syn.clone(), data]);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
}

#[test]
fn dns_observation_never_overrides_an_ip_literal_host() {
    let ip_literal = "198.51.100.20";
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let data = generate::tcp_packet(80, 1, 0x18, &generate::http_request_payload(ip_literal));
    let expected = data.clone();
    let mut pipeline = pipeline(observed_discord(60_000, fake_now()), [syn.clone(), data]);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "the security-review IP-literal rule wins over a DNS observation for the same IP"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
}

#[test]
fn expired_dns_observation_stays_direct() {
    let (syn, data) = ip_only_flow();
    let expected = data.clone();
    let clock = FakeClock::new();
    let observed_at = clock.wall_clock_ms();
    let resolver = observed_discord(1_000, observed_at);
    let strategy = StrategyId::new("split");
    let mut pipeline =
        Pipeline::new(
            PipelineConfig {
                strategies: vec![
                    Strategy::tcp_split(strategy.clone(), 5).expect("valid split profile")
                ],
                ..PipelineConfig::default()
            },
            FakePacketSource::new([syn.clone(), data]),
            FakePacketSink::new(),
            clock.clone(),
            FakeMetrics::new(),
            resolver,
        )
        .with_controller(AllowController {
            allowed: domain("discord.com"),
            strategy,
        });

    // Move only the wall clock: the monotonic handshake budget stays valid, so
    // the direct result is caused by the expired observation, not the budget.
    clock.set_wall_clock_ms(observed_at + 1_000);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "an expired observation must not classify the flow"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
}

#[test]
fn non_target_domain_stays_direct_byte_identical() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let data = generate::http_get(generate::UNKNOWN_HOST, 1);
    let expected = data.clone();
    let mut pipeline = pipeline(observed_discord(60_000, fake_now()), [syn.clone(), data]);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "Host beats a DNS observation, and a non-target domain stays direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
}
