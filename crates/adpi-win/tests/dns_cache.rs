//! Contract tests for the in-memory DNS cache.
//!
//! The cache only stores what the packet pipeline observed. It never sends a
//! DNS query, so these tests are fully offline and deterministic.

use std::net::IpAddr;

use adpi_model::DomainName;
use adpi_win::dns_cache::{DnsCache, DEFAULT_TTL_MS};

fn ip(last: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, last])
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("valid domain")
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
