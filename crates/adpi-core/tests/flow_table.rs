//! Тесты таблицы потоков: TTL, вытеснение, переполнение и однократная
//! классификация при сегментации handshake.
//!
//! Время двигает только FakeClock: ни sleep, ни системных часов.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_core::testing::FakeClock;
use adpi_core::{
    Classification, ClassificationEvidence, Clock, FlowEntry, FlowTable, FlowTableConfig,
    FlowUpdate, DEFAULT_FLOW_CAPACITY, DEFAULT_FLOW_TTL, HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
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

/// Отмечает SYN и возвращает sequence number первого байта данных (ISN+1).
fn syn(entry: &mut FlowEntry, isn: u32) -> u32 {
    assert_eq!(entry.observe_syn(isn), FlowUpdate::Unchanged);
    isn.wrapping_add(1)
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
fn data_packet_counter_is_monotonic_and_ignores_empty_segments() {
    let clock = FakeClock::new();
    let mut table = table(4, 30);
    let key = flow(TLS_PORT);
    let entry = table
        .get_or_create(key, clock.now())
        .expect("capacity is available");

    assert_eq!(entry.data_packets(), 0);
    assert_eq!(
        entry.observe_data_packet(0),
        0,
        "an ACK without payload is not a data packet"
    );
    assert_eq!(entry.observe_data_packet(300), 1);
    assert_eq!(entry.observe_syn(7), FlowUpdate::Unchanged);
    assert_eq!(
        entry.observe_data_packet(1),
        2,
        "a SYN must not reset the counter mid-flow"
    );
    assert_eq!(entry.observe_data_packet(1), 3);
    assert_eq!(entry.data_packets(), 3);
}

#[test]
fn mss_comes_only_from_the_server_syn_ack() {
    let clock = FakeClock::new();
    let mut table = table(4, 30);
    let key = flow(TLS_PORT);
    let entry = table
        .get_or_create(key, clock.now())
        .expect("capacity is available");

    assert_eq!(entry.mss(), None);
    entry.observe_client_mss(Some(0));
    assert_eq!(entry.mss(), None, "zero is not a usable MSS");
    entry.observe_client_mss(Some(1460));
    assert_eq!(
        entry.mss(),
        None,
        "the client SYN describes the reverse direction, not this receiver"
    );
    entry.observe_server_mss(Some(100));
    assert_eq!(
        entry.mss(),
        Some(100),
        "the SYN-ACK MSS bounds what the server accepts"
    );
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
fn zero_capacity_and_zero_ttl_keep_their_overflow_rules() {
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);
    let mut disabled = table(0, 60);
    assert!(disabled.get_or_create(first, Duration::ZERO).is_none());
    assert!(disabled.is_empty());

    let mut immediate = table(1, 0);
    assert!(immediate.get_or_create(first, Duration::ZERO).is_some());
    assert!(immediate.get_or_create(second, Duration::ZERO).is_some());
    assert_eq!(immediate.prune(Duration::ZERO), 1);
}

#[test]
fn overflow_rechecks_refreshed_and_replaced_flows_at_the_ttl_boundary() {
    let mut table = table(2, 10);
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);
    let third = flow(8443);
    let fourth = flow(8080);
    let at = Duration::from_secs;

    assert!(table.get_or_create(first, at(0)).is_some());
    assert!(table.get_or_create(second, at(2)).is_some());
    assert!(table.get_or_create(third, at(3)).is_none());
    assert!(table.get_or_create(first, at(5)).is_some());
    assert!(table.get_or_create(third, at(10)).is_none());
    assert!(table.get_or_create(third, at(11)).is_none());
    assert!(table.get_or_create(third, at(12)).is_some());
    assert!(table.lookup(&first, at(12)).is_some());
    assert_eq!(table.len(), 2);

    assert!(table.get_or_create(second, at(12)).is_none());
    assert!(table.remove(&first).is_some());
    // A replacement may carry an earlier timestamp after a clock rollback.
    assert!(table.get_or_create(fourth, at(4)).is_some());
    assert!(table.get_or_create(second, at(14)).is_some());
    assert!(table.lookup(&third, at(14)).is_some());
    assert_eq!(table.prune(at(22)), 1);
    assert_eq!(table.prune(at(24)), 1);
}

#[test]
fn a_mutable_entry_can_be_replaced_by_an_older_flow() {
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);
    let at = Duration::from_secs;
    for refresh in [false, true] {
        let mut old = table(1, 10);
        old.get_or_create(first, at(0)).unwrap();
        let mut current = table(1, 10);
        current.get_or_create(first, at(5)).unwrap();
        assert!(current.get_or_create(second, at(6)).is_none());
        let entry = if refresh {
            current.get_or_create(first, at(7))
        } else {
            current.entry_mut(&first, at(7))
        };
        *entry.unwrap() = old.remove(&first).unwrap();
        assert!(current.get_or_create(second, at(10)).is_some());
    }
}

#[test]
fn a_live_entry_is_never_evicted() {
    let clock = FakeClock::new();
    let mut table = table(1, 60);
    let first = flow(HTTP_PORT);
    let second = flow(TLS_PORT);

    table
        .get_or_create(first, clock.now())
        .unwrap()
        .observe_syn(100);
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

    table
        .get_or_create(key, clock.now())
        .unwrap()
        .observe_syn(100);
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

    table
        .get_or_create(key, clock.now())
        .unwrap()
        .observe_syn(100);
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

    table
        .get_or_create(key, clock.now())
        .unwrap()
        .observe_syn(100);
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
        let seq = syn(entry, 999);
        entry.observe_segment(seq, &hello)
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
fn duplicate_segment_before_classification_is_buffered_once() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("duplicate.example");
    let split = hello.len() / 2;
    let (head, tail) = hello.split_at(split);
    let base_seq = 2_000;

    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        let seq = syn(entry, base_seq - 1);
        assert_eq!(entry.observe_segment(seq, head), FlowUpdate::Unchanged);
        assert_eq!(entry.buffered_bytes(), head.len());
        assert_eq!(
            entry.observe_segment(seq, head),
            FlowUpdate::Unchanged,
            "a duplicate before classification must be ignored"
        );
        assert_eq!(
            entry.buffered_bytes(),
            head.len(),
            "the duplicate must not be buffered twice"
        );
        assert_eq!(entry.segments(), 2);
        assert!(entry.has_pending_handshake());
        assert!(entry.classification().is_none());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + split as u32, tail),
            FlowUpdate::Classified
        );
        assert_eq!(
            entry.observe_segment(base_seq + split as u32, tail),
            FlowUpdate::Unchanged,
            "the retransmitted tail must not create a second mutation"
        );
    }

    let entry = table.lookup(&key, clock.now()).expect("flow is tracked");
    assert_eq!(domain_of(entry), Some("duplicate.example"));
    assert_eq!(
        entry.classification().map(|item| item.evidence),
        Some(ClassificationEvidence::TlsSniReassembled)
    );
    assert!(!entry.has_pending_handshake());
    assert_eq!(entry.buffered_bytes(), 0);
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
        let seq = syn(entry, base_seq - 1);
        assert_eq!(seq, base_seq);
        assert_eq!(entry.observe_segment(seq, head), FlowUpdate::Unchanged);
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
        let seq = syn(entry, base_seq - 1);
        assert_eq!(
            entry.observe_segment(seq, first),
            FlowUpdate::Unchanged,
            "the valid head starts reassembly"
        );
        assert!(entry.has_pending_handshake());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + 2 * part as u32, third),
            FlowUpdate::Unchanged,
            "the tail arrives before the middle fragment"
        );
        assert!(entry.has_pending_handshake());
    }
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow is tracked");
        assert_eq!(
            entry.observe_segment(base_seq + part as u32, second),
            FlowUpdate::Classified,
            "the late middle fragment completes the ClientHello"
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
fn capture_without_syn_never_classifies_or_buffers() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let hello = client_hello("origin.example");
    let tls_key = flow(TLS_PORT);
    let http_key = flow(HTTP_PORT);

    {
        let entry = table
            .get_or_create(tls_key, clock.now())
            .expect("flow admitted");
        assert_eq!(
            entry.observe_segment(1_000, &hello),
            FlowUpdate::Unchanged,
            "a complete ClientHello is not proof of the TCP beginning"
        );
        assert!(entry.classification().is_none());
        assert_eq!(entry.buffered_bytes(), 0);
        assert!(!entry.has_pending_handshake());
    }
    {
        let entry = table
            .get_or_create(http_key, clock.now())
            .expect("flow admitted");
        assert_eq!(
            entry.observe_segment(1, b"GET / HTTP/1.1\r\nHost: Example.com\r\n\r\n"),
            FlowUpdate::Unchanged
        );
        assert!(entry.classification().is_none());
        assert_eq!(entry.buffered_bytes(), 0);
    }
}

#[test]
fn mid_stream_sequence_after_syn_is_not_classified() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("midstream.example");
    let head = &hello[..hello.len() / 2];

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    let origin = syn(entry, 1_000);
    assert_eq!(
        entry.observe_segment(origin + 100, &hello),
        FlowUpdate::Unchanged,
        "a complete handshake after a hole is not the TCP beginning"
    );
    assert_eq!(
        entry.observe_segment(origin + 100, head),
        FlowUpdate::Unchanged
    );
    assert_eq!(
        entry.observe_segment(origin - 10, &hello),
        FlowUpdate::Unchanged,
        "a sequence before the origin is outside the window"
    );
    assert!(entry.classification().is_none());
    assert_eq!(entry.buffered_bytes(), 0);
    assert!(!entry.has_pending_handshake());
}

#[test]
fn retransmitted_syn_does_not_reset_the_origin() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("retransmitted.example");

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    assert_eq!(entry.observe_syn(5_000), FlowUpdate::Unchanged);
    assert_eq!(entry.origin(), Some(5_001));
    assert_eq!(entry.observe_syn(9_000), FlowUpdate::Unchanged);
    assert_eq!(
        entry.origin(),
        Some(5_001),
        "a retransmitted SYN must not move the data origin"
    );
    assert_eq!(entry.observe_segment(5_001, &hello), FlowUpdate::Classified);
    assert_eq!(domain_of(entry), Some("retransmitted.example"));
}

#[test]
fn valid_syn_then_head_is_classified() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("valid-origin.example");

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    let origin = syn(entry, 42);
    assert_eq!(
        entry.observe_segment(origin, &hello),
        FlowUpdate::Classified
    );
    assert_eq!(domain_of(entry), Some("valid-origin.example"));
    assert_eq!(entry.origin(), Some(43));
}

#[test]
fn syn_origin_may_wrap_around_the_sequence_space() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("wrapped.example");

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    assert_eq!(entry.observe_syn(u32::MAX), FlowUpdate::Unchanged);
    assert_eq!(entry.origin(), Some(0));
    assert_eq!(entry.observe_segment(0, &hello), FlowUpdate::Classified);
    assert_eq!(domain_of(entry), Some("wrapped.example"));
}

#[test]
fn longer_same_sequence_retransmission_reassembles_across_wrap() {
    let mut flows = table(4, 60);
    let entry = flows.get_or_create(flow(TLS_PORT), Duration::ZERO).unwrap();
    let hello = client_hello("www.example.com");
    let origin = syn(entry, u32::MAX - 16);

    for len in [12, 12, 8, 32] {
        assert_eq!(
            entry.observe_segment(origin, &hello[..len]),
            FlowUpdate::Unchanged
        );
    }
    assert_eq!(
        entry.observe_segment(origin.wrapping_add(32), &hello[32..]),
        FlowUpdate::Classified
    );
    assert_eq!(domain_of(entry), Some("www.example.com"));
}

#[test]
fn conflicting_complete_retransmission_abandons_reassembly() {
    let mut flows = table(4, 60);
    let entry = flows.get_or_create(flow(TLS_PORT), Duration::ZERO).unwrap();
    let mut hello = client_hello("www.example.com");
    let origin = syn(entry, 100);
    assert_eq!(
        entry.observe_segment(origin, &hello[..16]),
        FlowUpdate::Unchanged
    );

    hello[12] ^= 1; // ClientHello random changes without invalidating the SNI.
    assert_eq!(entry.observe_segment(origin, &hello), FlowUpdate::Unchanged);
    assert!(!entry.has_pending_handshake());
    hello[12] ^= 1;
    assert_eq!(entry.observe_segment(origin, &hello), FlowUpdate::Unchanged);
    assert_eq!(domain_of(entry), None);
}

#[test]
fn multi_fragment_client_hello_reassembles_across_sequence_wrap() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("wrapped-segments.example");
    let origin = u32::MAX - 15;
    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    assert_eq!(
        entry.observe_syn(origin.wrapping_sub(1)),
        FlowUpdate::Unchanged
    );

    let chunks = hello.chunks(20).count();
    for (index, chunk) in hello.chunks(20).enumerate() {
        let seq = origin.wrapping_add((index * 20) as u32);
        let update = entry.observe_segment(seq, chunk);
        if index + 1 == chunks {
            assert_eq!(update, FlowUpdate::Classified);
        } else {
            assert_eq!(update, FlowUpdate::Unchanged);
        }
    }

    assert_eq!(domain_of(entry), Some("wrapped-segments.example"));
}

#[test]
fn segments_outside_the_origin_window_are_not_buffered() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);
    let hello = client_hello("window.example");
    let head = &hello[..10];

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    let origin = syn(entry, 10_000);
    assert_eq!(entry.observe_segment(origin, head), FlowUpdate::Unchanged);
    assert_eq!(entry.buffered_bytes(), head.len());

    let far = origin + MAX_HANDSHAKE_BYTES as u32;
    assert_eq!(
        entry.observe_segment(far, head),
        FlowUpdate::Unchanged,
        "a segment starting beyond the window is rejected"
    );
    assert_eq!(
        entry.observe_segment(origin + MAX_HANDSHAKE_BYTES as u32 - 1, head),
        FlowUpdate::Unchanged,
        "a segment crossing the window edge is rejected"
    );
    assert_eq!(entry.buffered_bytes(), head.len());
    assert!(entry.has_pending_handshake());
    assert!(entry.classification().is_none());
}

#[test]
fn unclassified_payload_is_never_buffered() {
    let clock = FakeClock::new();
    let mut table = table(4, 60);
    let key = flow(TLS_PORT);

    let entry = table
        .get_or_create(key, clock.now())
        .expect("flow admitted");
    let origin = syn(entry, 7_000);
    assert_eq!(
        entry.observe_segment(origin, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        FlowUpdate::Unchanged,
        "plaintext on 443 is not a handshake prefix"
    );
    assert_eq!(
        entry.buffered_bytes(),
        0,
        "Unclassified segments must not enter reassembly"
    );
    assert!(!entry.has_pending_handshake());
    assert!(entry.classification().is_none());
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
        let seq = syn(entry, 0);
        entry.observe_segment(seq, b"GET / HTTP/1.1\r\nHost: Example.com\r\n\r\n")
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
    let seq = syn(entry, 0);
    assert_eq!(entry.observe_segment(seq, &hello), FlowUpdate::Unchanged);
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
    // сегмент остаётся «неполным». 17-й фрагмент упирается в лимит числа
    // фрагментов, и поток навсегда уходит direct.
    let segment = [0x16, 0x03, 0x01, 0xff, 0xff];
    let base_seq = 100u32;

    let mut seq = base_seq;
    let mut peak = 0usize;
    {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        syn(entry, base_seq - 1);
    }
    for _ in 0..17 {
        let entry = table
            .get_or_create(key, clock.now())
            .expect("flow admitted");
        assert_eq!(entry.observe_segment(seq, &segment), FlowUpdate::Unchanged);
        peak = peak.max(entry.buffered_bytes());
        seq += segment.len() as u32;
    }

    assert!(peak <= MAX_HANDSHAKE_BYTES, "peak {peak} exceeds the limit");
    assert_eq!(peak, 16 * segment.len(), "16 fragments fit before give-up");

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
        let seq = syn(entry, 999);
        assert_eq!(
            entry.observe_segment(seq, &hello[..split]),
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
fn default_config_uses_the_documented_capacity_and_ttl() {
    let config = FlowTableConfig::default();
    let table = FlowTable::default();

    assert_eq!(DEFAULT_FLOW_CAPACITY, 4_096);
    assert_eq!(DEFAULT_FLOW_TTL, Duration::from_secs(120));
    assert_eq!(config.capacity, 4_096);
    assert_eq!(config.ttl, Duration::from_secs(120));
    assert_eq!(table.capacity(), 4_096);
    assert_eq!(table.ttl(), Duration::from_secs(120));
    assert_eq!(Classification::default(), Classification::unknown());
}

#[test]
fn udp_voice_suppresses_loss_after_first_server_reply() {
    use adpi_core::classify::UdpProtoClass;

    let mut table = FlowTable::default();
    let key = FlowKey::new(
        "192.0.2.10".parse().expect("ip"),
        "198.51.100.20".parse().expect("ip"),
        51_000,
        50_000,
        adpi_model::Protocol::Udp,
    );
    let entry = table
        .get_or_create(key, Duration::from_millis(10))
        .expect("flow created");
    entry.observe_udp_proto_class(UdpProtoClass::DiscordIpDiscovery);
    assert!(entry.is_udp_voice());
    assert!(!entry.udp_voice_reply_seen());
    assert!(!entry.udp_loss_suppressed());

    // Before the first server reply, losses still count.
    assert!(entry.record_udp_loss());
    assert_eq!(entry.udp_loss_count(), 1);

    // First server reply suppresses and clears loss penalties.
    assert!(entry.observe_udp_server_reply());
    assert!(entry.udp_voice_reply_seen());
    assert!(entry.udp_loss_suppressed());
    assert_eq!(entry.udp_loss_count(), 0);

    // Subsequent replies return false (not first reply) and silence/loss is ignored.
    assert!(!entry.observe_udp_server_reply());
    assert!(!entry.record_udp_loss());
    assert_eq!(entry.udp_loss_count(), 0);
}

#[test]
fn non_voice_udp_keeps_counting_loss_after_reply() {
    use adpi_core::classify::UdpProtoClass;

    let mut table = FlowTable::default();
    let key = FlowKey::new(
        "192.0.2.10".parse().expect("ip"),
        "198.51.100.20".parse().expect("ip"),
        51_001,
        50_100,
        adpi_model::Protocol::Udp,
    );
    let entry = table
        .get_or_create(key, Duration::from_millis(10))
        .expect("flow created");
    entry.observe_udp_proto_class(UdpProtoClass::RakNet);
    assert!(!entry.is_udp_voice());
    assert!(!entry.observe_udp_server_reply());
    assert!(!entry.udp_loss_suppressed());
    assert!(entry.record_udp_loss());
    assert_eq!(entry.udp_loss_count(), 1);
}
