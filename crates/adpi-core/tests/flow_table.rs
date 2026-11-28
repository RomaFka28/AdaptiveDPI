//! Тесты таблицы потоков: TTL, вытеснение, переполнение и однократная
//! классификация при сегментации handshake.
//!
//! Время двигает только FakeClock: ни sleep, ни системных часов.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_core::testing::FakeClock;
use adpi_core::{
    Classification, ClassificationEvidence, Clock, FlowEntry, FlowTable, FlowTableConfig,
    FlowUpdate, HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
};
use adpi_model::{DomainName, FlowKey, Protocol};

/// Клиентский поток из документационной сети RFC 5737.
fn flow(dst_port: u16) -> FlowKey {
    FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        51_515,
        dst_port,
        Protocol::Tcp,
    )
}

fn table(capacity: usize, ttl_seconds: u64) -> FlowTable {
    FlowTable::new(FlowTableConfig::new(
        capacity,
        Duration::from_secs(ttl_seconds),
    ))
}

fn known(domain: &str) -> Classification {
    Classification::known(
        DomainName::parse(domain).unwrap(),
        ClassificationEvidence::TlsSni,
    )
}

fn domain_of(entry: &FlowEntry) -> Option<&str> {
    entry.domain().map(DomainName::as_str)
}

/// Собирает настоящий TLS ClientHello с расширением server_name.
fn client_hello(host: &str) -> Vec<u8> {
    let mut server_name = Vec::new();
    server_name.push(0); // NameType host_name
    server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
    server_name.extend_from_slice(host.as_bytes());

    let mut server_name_list = Vec::new();
    server_name_list.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    server_name_list.extend_from_slice(&server_name);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(server_name_list.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_name_list);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x42; 32]);
    hello.push(0);
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = vec![1];
    handshake.extend_from_slice(&[
        (hello.len() >> 16) as u8,
        (hello.len() >> 8) as u8,
        hello.len() as u8,
    ]);
    handshake.extend_from_slice(&hello);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn new_flow_is_tracked_and_disappears_after_the_ttl() {
    let clock = FakeClock::new();
    let mut table = table(4, 30);
    let key = flow(TLS_PORT);

    assert!(table.is_empty());
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("capacity is available");
        assert_eq!(entry.key(), key);
        assert_eq!(entry.first_seen(), Duration::ZERO);
        assert_eq!(entry.last_seen(), Duration::ZERO);
        assert_eq!(entry.segments(), 0);
        assert!(!entry.is_classified());
    }
    assert_eq!(table.len(), 1);

    clock.advance_ms(29_000);
    assert!(table.lookup(&key, clock.now()).is_some());

    clock.advance_ms(2_000);
    assert!(
        table.lookup(&key, clock.now()).is_none(),
        "idle ttl of 30 s has elapsed"
    );
    assert_eq!(
        table.len(),
        1,
        "expiry is lazy until prune or capacity pressure"
    );
    assert_eq!(table.prune(clock.now()), 1);
    assert!(table.is_empty());
}

#[test]
fn lookup_never_creates_a_flow_and_never_extends_its_ttl() {
    let clock = FakeClock::new();
    let mut table = table(4, 10);
    let key = flow(HTTP_PORT);

    assert!(table.lookup(&key, clock.now()).is_none());
    assert!(table.is_empty());

    assert!(table.get_or_create(key, clock.now()).is_some());
    clock.advance_ms(9_000);
    assert!(table.lookup(&key, clock.now()).is_some());
    clock.advance_ms(1_001);
    assert!(table.lookup(&key, clock.now()).is_none());
}

#[test]
fn get_or_create_refreshes_the_idle_timer() {
    let clock = FakeClock::new();
    let mut table = table(4, 30);
    let key = flow(TLS_PORT);

    assert!(table.get_or_create(key, clock.now()).is_some());
    clock.advance_ms(20_000);
    assert!(table.get_or_create(key, clock.now()).is_some());
    clock.advance_ms(20_000);
    assert!(
        table.lookup(&key, clock.now()).is_some(),
        "flow was touched at 20 s, ttl is 30 s"
    );
    clock.advance_ms(11_000);
    assert!(table.lookup(&key, clock.now()).is_none());
}

#[test]
fn full_table_sends_new_flows_direct() {
    let clock = FakeClock::new();
    let mut table = table(2, 60);
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);
    let third = flow(8443);

    assert!(table.get_or_create(first, clock.now()).is_some());
    assert!(table.get_or_create(second, clock.now()).is_some());

    assert!(
        table.get_or_create(third, clock.now()).is_none(),
        "a new flow over capacity must go direct"
    );
    assert_eq!(table.len(), 2);
    assert!(table.lookup(&third, clock.now()).is_none());

    table.remove(&first).expect("first flow is tracked");
    assert!(table.get_or_create(third, clock.now()).is_some());
    assert_eq!(table.len(), 2);
}

#[test]
fn expired_entries_are_evicted_before_overflow() {
    let clock = FakeClock::new();
    let mut table = table(1, 10);
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);

    assert!(table.get_or_create(first, clock.now()).is_some());

    clock.advance_ms(10_001);
    assert!(table.get_or_create(second, clock.now()).is_some());
    assert!(table.lookup(&first, clock.now()).is_none());
    assert!(table.lookup(&second, clock.now()).is_some());
    assert_eq!(table.len(), 1);
}

#[test]
fn a_live_entry_is_never_evicted() {
    let clock = FakeClock::new();
    let mut table = table(1, 60);
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);

    assert_eq!(
        table.update(first, clock.now(), known("example.com")),
        FlowUpdate::Classified
    );
    assert_eq!(
        table.update(second, clock.now(), known("other.example")),
        FlowUpdate::Overflow
    );
    assert_eq!(
        table.lookup(&first, clock.now()).and_then(domain_of),
        Some("example.com")
    );
}

#[test]
fn classification_is_recorded_exactly_once() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);

    assert_eq!(
        table.update(key, clock.now(), known("first.example")),
        FlowUpdate::Classified
    );
    assert_eq!(
        table.update(key, clock.now(), known("second.example")),
        FlowUpdate::Unchanged
    );
    assert_eq!(
        table.lookup(&key, clock.now()).and_then(domain_of),
        Some("first.example"),
        "a second classification must not replace the first"
    );
}

#[test]
fn unknown_classification_can_be_upgraded_to_a_known_domain() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);

    assert_eq!(
        table.update(key, clock.now(), Classification::unknown()),
        FlowUpdate::Unchanged
    );
    assert_eq!(
        table.update(key, clock.now(), known("example.com")),
        FlowUpdate::Classified
    );
    assert_eq!(
        table.update(key, clock.now(), Classification::unknown()),
        FlowUpdate::Unchanged,
        "an unknown classification must not erase a known domain"
    );
    assert_eq!(
        table.lookup(&key, clock.now()).and_then(domain_of),
        Some("example.com")
    );
}

#[test]
fn remove_returns_the_entry() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);

    assert!(table.get_or_create(key, clock.now()).is_some());
    assert_eq!(
        table.update(key, clock.now(), known("example.com")),
        FlowUpdate::Classified
    );

    let removed = table.remove(&key).expect("flow is tracked");
    assert_eq!(removed.key(), key);
    assert_eq!(domain_of(&removed), Some("example.com"));
    assert!(table.remove(&key).is_none());
    assert!(table.is_empty());
}

#[test]
fn prune_counts_only_expired_entries() {
    let clock = FakeClock::new();
    let mut table = table(4, 10);
    let old = flow(HTTP_PORT);
    let fresh = flow(TLS_PORT);

    assert!(table.get_or_create(old, clock.now()).is_some());
    clock.advance_ms(6_000);
    assert!(table.get_or_create(fresh, clock.now()).is_some());

    clock.advance_ms(5_000);
    assert_eq!(table.prune(clock.now()), 1);
    assert!(table.lookup(&old, clock.now()).is_none());
    assert!(table.lookup(&fresh, clock.now()).is_some());
}

#[test]
fn single_segment_client_hello_is_classified() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("example.com");

    let update = {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        entry.observe_segment(1_000, &hello)
    };
    assert_eq!(update, FlowUpdate::Classified);

    let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
    assert_eq!(domain_of(entry), Some("example.com"));
    assert_eq!(
        entry.classification().map(|item| item.evidence),
        Some(ClassificationEvidence::TlsSni)
    );
    assert_eq!(entry.segments(), 1);
    assert!(!entry.has_pending_handshake());
}

#[test]
fn duplicate_segment_does_not_mutate_the_flow_twice() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("example.com");

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(entry.observe_segment(2_000, &hello), FlowUpdate::Classified);
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(entry.observe_segment(2_000, &hello), FlowUpdate::Unchanged);
        assert_eq!(entry.segments(), 2);
        assert_eq!(domain_of(entry), Some("example.com"));
        assert_eq!(
            entry.classification().map(|item| item.evidence),
            Some(ClassificationEvidence::TlsSni)
        );
    }
}

#[test]
fn segmented_client_hello_is_reassembled_once() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("segmented.example");
    let split = hello.len() / 2;
    let (head, tail) = hello.split_at(split);
    let base_seq = 5_000;

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(entry.observe_segment(base_seq, head), FlowUpdate::Unchanged);
        assert!(entry.has_pending_handshake());
        assert_eq!(entry.buffered_bytes(), head.len());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + split as u32, tail),
            FlowUpdate::Classified
        );
    }

    let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
    assert_eq!(domain_of(entry), Some("segmented.example"));
    assert_eq!(
        entry.classification().map(|item| item.evidence),
        Some(ClassificationEvidence::TlsSniReassembled)
    );
    assert!(!entry.has_pending_handshake());
    assert_eq!(entry.buffered_bytes(), 0);

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + split as u32, tail),
            FlowUpdate::Unchanged,
            "the retransmitted tail must not create a second mutation"
        );
    }
}

#[test]
fn out_of_order_segments_are_reassembled_without_a_second_mutation() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("reordered.example");
    let part = hello.len() / 3;
    let (first, rest) = hello.split_at(part);
    let (second, third) = rest.split_at(part);
    let base_seq = 9_000;

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(
            entry.observe_segment(base_seq + part as u32, second),
            FlowUpdate::Unchanged,
            "the middle segment alone is not a ClientHello"
        );
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + 2 * part as u32, third),
            FlowUpdate::Unchanged
        );
        assert!(entry.has_pending_handshake());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq, first),
            FlowUpdate::Classified,
            "the missing head completes the ClientHello"
        );
    }

    let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
    assert_eq!(domain_of(entry), Some("reordered.example"));
    assert_eq!(
        entry.classification().map(|item| item.evidence),
        Some(ClassificationEvidence::TlsSniReassembled)
    );
    assert!(!entry.has_pending_handshake());

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        for (seq, bytes) in [
            (base_seq, first),
            (base_seq + part as u32, second),
            (base_seq + 2 * part as u32, third),
        ] {
            assert_eq!(
                entry.observe_segment(seq, bytes),
                FlowUpdate::Unchanged,
                "a replayed segment must not mutate the flow again"
            );
        }
    }
}

#[test]
fn http_host_is_classified_from_a_single_segment() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(HTTP_PORT);

    let update = {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        entry.observe_segment(1, b"GET / HTTP/1.1\r\nHost: Example.com\r\n\r\n")
    };
    assert_eq!(update, FlowUpdate::Classified);

    let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
    assert_eq!(domain_of(entry), Some("example.com"));
    assert_eq!(
        entry.classification().map(|item| item.evidence),
        Some(ClassificationEvidence::HttpHost)
    );
}

#[test]
fn non_mvp_ports_are_never_buffered() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(8080);
    let hello = client_hello("example.com");

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    assert_eq!(entry.observe_segment(1, &hello), FlowUpdate::Unchanged);
    assert_eq!(entry.buffered_bytes(), 0);
    assert!(!entry.has_pending_handshake());
    assert!(entry.classification().is_none());
}

#[test]
fn reassembly_is_bounded_and_gives_up() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);

    // Заголовок записи обещает 65535 байт, но продолжения не будет: каждый
    // сегмент остаётся «неполным», пока лимит пересборки не остановит поток.
    let mut segment = vec![0x16, 0x03, 0x01, 0xff, 0xff];
    segment.resize(1_024, 0);

    let mut seq = 0u32;
    let mut peak = 0usize;
    for _ in 0..12 {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(entry.observe_segment(seq, &segment), FlowUpdate::Unchanged);
        peak = peak.max(entry.buffered_bytes());
        seq += segment.len() as u32;
    }

    assert!(peak <= MAX_HANDSHAKE_BYTES, "peak {peak} exceeds the limit");

    {
        let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
        assert_eq!(
            entry.buffered_bytes(),
            0,
            "the buffer is released on give-up"
        );
        assert!(!entry.has_pending_handshake());
        assert!(entry.classification().is_none());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(
            entry.observe_segment(seq, &segment),
            FlowUpdate::Unchanged,
            "a flow that gave up never buffers again"
        );
        assert_eq!(entry.buffered_bytes(), 0);
    }
}

#[test]
fn ttl_expiry_drops_pending_reassembly() {
    let clock = FakeClock::new();
    let mut table = table(4, 10);
    let key = flow(TLS_PORT);
    let hello = client_hello("example.com");
    let split = hello.len() / 2;

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(
            entry.observe_segment(1_000, &hello[..split]),
            FlowUpdate::Unchanged
        );
        assert!(entry.has_pending_handshake());
    }

    clock.advance_ms(10_001);
    assert!(table.lookup(&key, clock.now()).is_none());

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted again");
    assert_eq!(entry.first_seen(), Duration::from_millis(10_001));
    assert!(!entry.has_pending_handshake());
    assert_eq!(
        entry.observe_segment(1_000 + split as u32, &hello[split..]),
        FlowUpdate::Unchanged,
        "the tail alone is not a ClientHello"
    );
}

#[test]
fn default_config_tracks_flows_with_a_bounded_ttl() {
    let config = FlowTableConfig::default();
    let table = FlowTable::default();

    assert!(config.capacity >= 1_024);
    assert!(config.ttl >= Duration::from_secs(30));
    assert_eq!(table.capacity(), config.capacity);
    assert_eq!(table.ttl(), config.ttl);
    assert_eq!(Classification::default(), Classification::unknown());
}
