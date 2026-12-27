//! Адверсариальный DPI-симулятор: детерминированная модель middlebox,
//! которая собирает TCP-сегменты и ищет SNI в ClientHello.
//!
//! Модель нужна как доказательство ценности disordered split без сети и
//! WinDivert: она не открывает сокетов и не зависит от реального времени.
//!
//! ## Модель
//!
//! - Опорная точка — sequence первого наблюдённого сегмента. Middlebox
//!   собирает непрерывный интервал `[start, expected)` относительно неё.
//! - Сегмент впереди интервала принимается, только если разрыв до `expected`
//!   не больше `reorder_window` байт.
//! - Сегмент позади опорной точки принимается, только если он отстоит от неё
//!   не дальше `reorder_window` байт; иначе он отбрасывается как слишком
//!   далёкий для буфера переупорядочивания.
//! - Отброшенный сегмент или незакрытый разрыв запускает таймер в тиках.
//!   Один тик — один пришедший сегмент; после `timeout` тиков middlebox
//!   сдаётся и поток считается непроанализированным.
//! - Поток BLOCKED, только если собранный префикс начинается с полного
//!   ClientHello и `extract_sni` находит имя. Иначе PASSED.
//!
//! ## Допущения
//!
//! - Один TCP-поток без переполнения sequence: в фикстуре sequence около
//!   `0x1122_3344`, координаты считаются в `i64` от опорной точки.
//! - `reorder_window` и `timeout` — параметры модели, а не измерение
//!   реального ТСПУ; таймаут измеряется в сегментах, а не в миллисекундах.
//! - Перекрытие sequence не моделируется: профиль использует `seqovl = 0`.

use adpi_model::{PacketAddr, StrategyId};
use adpi_packet::{extract_sni, fix_ipv4_checksum, fix_tcp_checksum, PacketView};
use adpi_strategies::{
    Strategy, StrategyProfile, TlsRecordSplitProfile, TlsSplitPosition, TransformPlan,
};

const SRC_IP: [u8; 4] = [203, 0, 113, 10];
const DST_IP: [u8; 4] = [198, 51, 100, 20];
const SRC_PORT: u16 = 50_000;
const DST_PORT: u16 = 443;
const SEQ: u32 = 0x1122_3344;
const ACK: u32 = 0x5566_7788;
const TCP_PSH_ACK: u8 = 0x18;

/// SNI, который ищет middlebox; имя попадает в фикстуру ClientHello.
const TEST_SNI: &str = "discord.com";
/// Окно меньше расстояния от последнего сегмента до начала ClientHello.
const SMALL_WINDOW: usize = 16;
/// Сколько тиков middlebox ждёт заполнения разрыва.
const TIMEOUT_TICKS: u64 = 8;

fn outbound_addr() -> PacketAddr {
    PacketAddr::outbound()
}

fn ipv4_header(payload_len: usize) -> Vec<u8> {
    let total_len = u16::try_from(20 + 20 + payload_len).expect("packet fits IPv4");
    let mut header = vec![0_u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    header[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
    header[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    header[8] = 64;
    header[9] = 6;
    header[12..16].copy_from_slice(&SRC_IP);
    header[16..20].copy_from_slice(&DST_IP);
    header
}

fn tcp_header(seq: u32) -> Vec<u8> {
    let mut header = vec![0_u8; 20];
    header[0..2].copy_from_slice(&SRC_PORT.to_be_bytes());
    header[2..4].copy_from_slice(&DST_PORT.to_be_bytes());
    header[4..8].copy_from_slice(&seq.to_be_bytes());
    header[8..12].copy_from_slice(&ACK.to_be_bytes());
    header[12] = 5 << 4;
    header[13] = TCP_PSH_ACK;
    header[14..16].copy_from_slice(&0xffff_u16.to_be_bytes());
    header
}

fn tcp_packet(payload: &[u8]) -> Vec<u8> {
    let mut packet = ipv4_header(payload.len());
    packet.extend_from_slice(&tcp_header(SEQ));
    packet.extend_from_slice(payload);
    fix_ipv4_checksum(&mut packet).expect("ipv4 test packet");
    fix_tcp_checksum(&mut packet).expect("tcp test packet");
    packet
}

/// Собирает минимальный корректный TLS ClientHello с указанным SNI.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend((0..32_u8).map(|value| value.wrapping_mul(7).wrapping_add(0x5a)));
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    let server_name_list_len = 1 + 2 + name.len();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(
        &u16::try_from(2 + server_name_list_len)
            .expect("sni extension fits")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(
        &u16::try_from(server_name_list_len)
            .expect("sni list fits")
            .to_be_bytes(),
    );
    extensions.push(0);
    extensions.extend_from_slice(&u16::try_from(name.len()).expect("sni fits").to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("extensions fit")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).expect("handshake fits");
    let mut handshake = vec![
        0x01,
        ((handshake_len >> 16) & 0xff) as u8,
        ((handshake_len >> 8) & 0xff) as u8,
        (handshake_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);

    let record_len = u16::try_from(handshake.len()).expect("record fits");
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Параметры реассемблера middlebox.
#[derive(Clone, Copy, Debug)]
struct SimulatorConfig {
    /// Допустимое расстояние в байтах от первого наблюдённого байта
    /// (и вперёд от `expected`), в пределах которого сегмент удерживается.
    reorder_window: usize,
    /// Сколько тиков middlebox ждёт заполнения разрыва.
    timeout: u64,
}

/// Итог наблюдения за потоком.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    /// Middlebox собрал ClientHello и нашёл SNI.
    Blocked { sni: String },
    /// Middlebox не смог собрать ClientHello.
    Passed { reason: PassReason },
}

/// Почему middlebox не заблокировал поток.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PassReason {
    /// Был разрыв или отброшенный сегмент, и таймаут истёк.
    TimedOut,
    /// Собранный префикс не является полным ClientHello, но разрыва нет.
    Incomplete,
}

/// Детерминированный реассемблер сегментов.
struct DpiSimulator {
    config: SimulatorConfig,
    /// Sequence первого наблюдённого сегмента.
    anchor: Option<i64>,
    /// Начало непрерывно покрытого префикса относительно `anchor`.
    start: i64,
    /// Первый непокрытый байт относительно `anchor`.
    expected: i64,
    /// Все принятые сегменты: смещение от `anchor` и payload.
    placed: Vec<(i64, Vec<u8>)>,
    /// Номер пришедшего сегмента, используется как тик таймера.
    tick: u64,
    /// Тик, на котором впервые возник незакрытый разрыв.
    gap_tick: Option<u64>,
    /// Сколько сегментов отброшено как слишком далёкие.
    rejected: usize,
    /// Таймаут уже истёк во время наблюдения.
    timed_out: bool,
}

impl DpiSimulator {
    fn new(config: SimulatorConfig) -> Self {
        Self {
            config,
            anchor: None,
            start: 0,
            expected: 0,
            placed: Vec::new(),
            tick: 0,
            gap_tick: None,
            rejected: 0,
            timed_out: false,
        }
    }

    /// Принимает один сегмент в порядке прихода.
    fn observe(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() || self.timed_out {
            return;
        }
        self.tick += 1;
        if let Some(gap_tick) = self.gap_tick {
            if self.tick.saturating_sub(gap_tick) > self.config.timeout {
                self.timed_out = true;
                return;
            }
        }

        let anchor = *self.anchor.get_or_insert(i64::from(seq));
        let rel = i64::from(seq) - anchor;
        let window = i64::try_from(self.config.reorder_window).expect("window fits i64");

        // Байты до первого наблюдённого сегмента достижимы только в пределах
        // окна: иначе middlebox не может удержать такой далёкий сегмент.
        if rel < 0 && -rel > window {
            self.reject();
            return;
        }
        // Разрыв впереди допустим только внутри окна.
        if rel > self.expected && rel - self.expected > window {
            self.reject();
            return;
        }

        self.placed.push((rel, payload.to_vec()));
        self.recompute_bounds();
        self.update_gap();
    }

    fn reject(&mut self) {
        self.rejected += 1;
        self.gap_tick.get_or_insert(self.tick);
    }

    /// Расширяет непрерывный интервал `[start, expected)` принятыми
    /// сегментами. Повторяется, пока есть что присоединить.
    fn recompute_bounds(&mut self) {
        loop {
            let mut changed = false;
            for (key, bytes) in &self.placed {
                let end = *key + i64::try_from(bytes.len()).expect("segment length fits i64");
                if *key <= self.expected && end > self.expected {
                    self.expected = end;
                    changed = true;
                }
                if end >= self.start && *key < self.start {
                    self.start = *key;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn update_gap(&mut self) {
        let has_gap = self.rejected > 0 || self.placed.iter().any(|(key, _)| *key > self.expected);
        if has_gap {
            self.gap_tick.get_or_insert(self.tick);
        } else {
            self.gap_tick = None;
        }
    }

    /// Возвращает непрерывный префикс от `start` до `expected`.
    fn assembled_prefix(&self) -> Vec<u8> {
        if self.anchor.is_none() || self.expected <= self.start {
            return Vec::new();
        }
        let len = usize::try_from(self.expected - self.start).expect("prefix length fits usize");
        let mut prefix = vec![0_u8; len];
        let mut covered = vec![false; len];
        for (key, bytes) in &self.placed {
            let segment_end = *key + i64::try_from(bytes.len()).expect("segment length fits i64");
            let from = (*key).max(self.start);
            let to = segment_end.min(self.expected);
            if from >= to {
                continue;
            }
            let destination = usize::try_from(from - self.start).expect("destination fits usize");
            let source = usize::try_from(from - *key).expect("source fits usize");
            let count = usize::try_from(to - from).expect("copy length fits usize");
            prefix[destination..destination + count]
                .copy_from_slice(&bytes[source..source + count]);
            covered[destination..destination + count].fill(true);
        }
        debug_assert!(
            covered.iter().all(|byte| *byte),
            "the covered interval must stay contiguous"
        );
        prefix
    }

    /// Завершает наблюдение: сначала проверяет SNI, затем ждёт таймаут.
    fn finish(mut self) -> Verdict {
        let prefix = self.assembled_prefix();
        if let Ok(sni) = extract_sni(&prefix) {
            if !sni.is_empty() {
                return Verdict::Blocked {
                    sni: sni.to_owned(),
                };
            }
        }

        // Middlebox ждёт ещё `timeout` тиков, после чего фиксирует обрыв.
        self.tick = self.tick.saturating_add(self.config.timeout + 1);
        let gap_expired = match self.gap_tick {
            Some(gap_tick) => self.tick.saturating_sub(gap_tick) > self.config.timeout,
            None => false,
        };
        let reason = if self.timed_out || gap_expired || self.rejected > 0 {
            PassReason::TimedOut
        } else {
            PassReason::Incomplete
        };
        Verdict::Passed { reason }
    }
}

fn tls_split_strategy(disorder: bool) -> Strategy {
    let profile = TlsRecordSplitProfile::with_positions(vec![
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
    ])
    .expect("valid positions")
    .with_desync(disorder, 0)
    .expect("valid desync");
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(profile),
    )
}

fn split_plan(disorder: bool) -> TransformPlan {
    let payload = client_hello(TEST_SNI);
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let plan = tls_split_strategy(disorder).apply(&view);
    assert_eq!(
        plan.outputs.len(),
        3,
        "sni and midsld positions must give three segments"
    );
    assert!(!plan.is_fail_open(), "the split must change the traffic");
    plan
}

/// Возвращает сегменты в порядке отправки: sequence и TCP payload.
fn send_order(plan: &TransformPlan) -> Vec<(u32, Vec<u8>)> {
    plan.outputs
        .iter()
        .map(|output| {
            let view = PacketView::parse(&output.bytes, &output.address).expect("output parses");
            let seq = view.tcp().expect("tcp segment").header.seq;
            let payload = view.tcp_payload().expect("tcp payload").to_vec();
            (seq, payload)
        })
        .collect()
}

fn simulate(segments: &[(u32, Vec<u8>)], config: SimulatorConfig) -> Verdict {
    let mut simulator = DpiSimulator::new(config);
    for (seq, payload) in segments {
        simulator.observe(*seq, payload);
    }
    simulator.finish()
}

#[test]
fn ordered_split_is_blocked_but_disordered_small_window_passes() {
    let ordered_segments = send_order(&split_plan(false));
    assert!(
        ordered_segments
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0),
        "the ordered plan must send segments in ascending sequence order"
    );
    let ordered = simulate(
        &ordered_segments,
        SimulatorConfig {
            reorder_window: SMALL_WINDOW,
            timeout: TIMEOUT_TICKS,
        },
    );

    let disordered_segments = send_order(&split_plan(true));
    assert!(
        disordered_segments[0].0 > disordered_segments[disordered_segments.len() - 1].0,
        "disorder must send the last segment first"
    );
    assert!(
        disordered_segments[0].0 > disordered_segments[1].0,
        "disorder must not fall back to ascending order"
    );
    let disordered = simulate(
        &disordered_segments,
        SimulatorConfig {
            reorder_window: SMALL_WINDOW,
            timeout: TIMEOUT_TICKS,
        },
    );

    assert_eq!(
        ordered,
        Verdict::Blocked {
            sni: TEST_SNI.to_owned(),
        }
    );
    assert_eq!(
        disordered,
        Verdict::Passed {
            reason: PassReason::TimedOut,
        }
    );
    assert_ne!(
        ordered, disordered,
        "ordered and disordered plans must have different outcomes"
    );
}

#[test]
fn disorder_is_reassembled_when_the_window_covers_the_split_distance() {
    let payload_len = client_hello(TEST_SNI).len();
    let disordered_segments = send_order(&split_plan(true));
    let verdict = simulate(
        &disordered_segments,
        SimulatorConfig {
            reorder_window: payload_len,
            timeout: TIMEOUT_TICKS,
        },
    );

    assert_eq!(
        verdict,
        Verdict::Blocked {
            sni: TEST_SNI.to_owned(),
        },
        "a window as wide as the whole record lets the middlebox wait for the start"
    );
}

/// RFC 9293 receiver TCP reassembler starting at `RCV.NXT = initial_seq`.
///
/// Skips `OutPacketKind::Fake` packets (dropped via low TTL / badsum / MD5),
/// trims any leading bytes strictly before `initial_seq` (using wrapping 32-bit
/// signed sequence arithmetic), and checks that the resulting stream has zero
/// gaps and matches the original payload byte-for-byte.
fn rfc9293_reassemble(plan: &TransformPlan, initial_seq: u32, expected_len: usize) -> Vec<u8> {
    let mut assembled = vec![0_u8; expected_len];
    let mut covered = vec![false; expected_len];

    for output in &plan.outputs {
        if output.kind == adpi_strategies::OutPacketKind::Fake {
            continue;
        }
        let view = PacketView::parse(&output.bytes, &output.address).expect("output parses");
        let seq = view.tcp().expect("tcp").header.seq;
        let payload = view.tcp_payload().expect("payload");
        let rel = seq.wrapping_sub(initial_seq) as i32 as i64;
        for (i, &byte) in payload.iter().enumerate() {
            let pos = rel + i64::try_from(i).expect("index fits i64");
            if pos < 0 {
                // RFC 9293: bytes strictly below RCV.NXT are trimmed.
                continue;
            }
            let pos = usize::try_from(pos).expect("pos fits usize");
            assert!(
                pos < expected_len,
                "reassembled byte at {pos} exceeds expected length {expected_len}"
            );
            if covered[pos] {
                assert_eq!(
                    assembled[pos], byte,
                    "conflicting overlapping byte at offset {pos}"
                );
            } else {
                assembled[pos] = byte;
                covered[pos] = true;
            }
        }
    }

    assert!(
        covered.iter().all(|&b| b),
        "reassembled stream has gaps: covered {}/{} bytes",
        covered.iter().filter(|&&b| b).count(),
        expected_len
    );
    assembled
}

fn default_hostfakesplit_options() -> adpi_strategies::HostFakeSplitOptions {
    adpi_strategies::HostFakeSplitOptions {
        fake_host: adpi_model::DomainName::parse("www.google.com").expect("valid domain"),
        ttl: 3,
        auto_ttl: None,
        midhost: None,
        disorder_after: false,
        altorder: 0,
        nofake2: false,
        badsum: false,
        tcp_md5: false,
        ip_id_zero: false,
        ack_offset: 0,
    }
}

#[test]
fn hostfakesplit_reassembles_byte_for_byte_and_covers_all_variants() {
    use adpi_strategies::{HostFakeSplitProfile, OutPacketKind};

    let payload = client_hello(TEST_SNI);
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let info = adpi_packet::client_hello_info(&payload).expect("client hello info");
    let host_start = info.host_name_offset;
    let host_len = info.host_name_len;

    let cases = [
        ("default", default_hostfakesplit_options(), 5, 2, 0_u8),
        (
            "midhost_disorder",
            adpi_strategies::HostFakeSplitOptions {
                midhost: Some(TlsSplitPosition::MID_SLD),
                disorder_after: true,
                ..default_hostfakesplit_options()
            },
            6,
            2,
            0,
        ),
        (
            "altorder1",
            adpi_strategies::HostFakeSplitOptions {
                altorder: 1,
                ..default_hostfakesplit_options()
            },
            5,
            2,
            1,
        ),
        (
            "nofake2",
            adpi_strategies::HostFakeSplitOptions {
                nofake2: true,
                ..default_hostfakesplit_options()
            },
            4,
            1,
            0,
        ),
        (
            "badsum_md5",
            adpi_strategies::HostFakeSplitOptions {
                badsum: true,
                tcp_md5: true,
                ip_id_zero: true,
                ack_offset: -10,
                ..default_hostfakesplit_options()
            },
            5,
            2,
            0,
        ),
    ];

    for (label, opts, expected_total, expected_fakes, altorder) in cases {
        let profile = HostFakeSplitProfile::new(opts).expect("valid hostfakesplit options");
        let strategy = Strategy::new(
            StrategyId::new("tls_hostfakesplit"),
            StrategyProfile::HostFakeSplit(profile),
        );
        let plan = strategy.apply(&view);
        assert!(!plan.is_fail_open(), "{label}: must transform traffic");
        assert_eq!(plan.outputs.len(), expected_total, "{label}: output count");

        let fakes: Vec<_> = plan
            .outputs
            .iter()
            .filter(|o| o.kind == OutPacketKind::Fake)
            .collect();
        assert_eq!(fakes.len(), expected_fakes, "{label}: fake count");
        for fake in &fakes {
            assert!(fake.impostor, "{label}: fake must be marked impostor");
            assert!(
                fake.address.impostor,
                "{label}: fake.address.impostor must be true"
            );
            assert_eq!(
                fake.address.preserve_tcp_checksum,
                label == "badsum_md5",
                "{label}: fake.address.preserve_tcp_checksum must match badsum"
            );
            let fview = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
            assert_eq!(
                fview.tcp().expect("tcp").header.seq,
                SEQ.wrapping_add(u32::try_from(host_start).expect("fits u32")),
                "{label}: fake seq must match host_start"
            );
            assert_eq!(
                fview.tcp_payload().expect("payload").len(),
                host_len,
                "{label}: fake len must match host_len"
            );
            if label == "badsum_md5" {
                let header_sum = u16::from_be_bytes([fake.bytes[36], fake.bytes[37]]);
                let expected_sum =
                    adpi_packet::tcp_checksum(&fake.bytes).expect("compute tcp checksum");
                assert_ne!(
                    header_sum, expected_sum,
                    "{label}: fake checksum must be corrupted"
                );
                assert_eq!(
                    fview.ipv4().header_len,
                    20,
                    "{label}: ipv4 header stays 20 bytes"
                );
                assert!(
                    fview.tcp().expect("tcp").header.header_len > 20,
                    "{label}: tcp_md5 must append option bytes"
                );
                assert_eq!(&fake.bytes[4..6], &[0, 0], "{label}: ip_id_zero");
                assert_eq!(
                    fview.tcp().expect("tcp").header.ack,
                    ACK.wrapping_add_signed(-10),
                    "{label}: ack_offset"
                );
            }
        }

        // Verify wire order for altorder.
        if altorder == 0 {
            assert_eq!(
                plan.outputs[1].kind,
                OutPacketKind::Fake,
                "{label}: altorder 0"
            );
        } else {
            assert_eq!(
                plan.outputs[1].kind,
                OutPacketKind::Rewritten,
                "{label}: altorder 1"
            );
            assert_eq!(
                plan.outputs[2].kind,
                OutPacketKind::Fake,
                "{label}: altorder 1"
            );
        }

        // Only the last real segment (suffix) keeps TCP_FLAG_PSH.
        let real_outputs: Vec<_> = plan
            .outputs
            .iter()
            .filter(|o| o.kind == OutPacketKind::Rewritten)
            .collect();
        for (idx, out) in real_outputs.iter().enumerate() {
            let rv = PacketView::parse(&out.bytes, &out.address).expect("real parses");
            let has_psh = (rv.tcp().expect("tcp").header.flags & adpi_packet::TCP_FLAG_PSH) != 0;
            assert_eq!(
                has_psh,
                idx + 1 == real_outputs.len(),
                "{label}: PSH only on suffix"
            );
        }

        let reassembled = rfc9293_reassemble(&plan, SEQ, payload.len());
        assert_eq!(
            reassembled, payload,
            "{label}: RFC 9293 reassembly must match original ClientHello byte-for-byte"
        );
    }
}

#[test]
fn hostfakesplit_fails_open_on_non_client_hello_control_flags_and_bad_midhost() {
    use adpi_strategies::HostFakeSplitProfile;

    let profile =
        HostFakeSplitProfile::new(default_hostfakesplit_options()).expect("valid options");
    let strategy = Strategy::new(
        StrategyId::new("tls_hostfakesplit"),
        StrategyProfile::HostFakeSplit(profile),
    );

    // Non-ClientHello payload (HTTP GET).
    let http_bytes = tcp_packet(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let http_view = PacketView::parse(&http_bytes, &outbound_addr()).expect("parses");
    assert!(strategy.apply(&http_view).is_fail_open());

    // Control flag (SYN).
    let mut syn_bytes = tcp_packet(&client_hello(TEST_SNI));
    syn_bytes[33] |= 0x02;
    fix_tcp_checksum(&mut syn_bytes).expect("checksum");
    let syn_view = PacketView::parse(&syn_bytes, &outbound_addr()).expect("parses");
    assert!(strategy.apply(&syn_view).is_fail_open());

    // Out-of-range midhost (`sniext` is before `host_start`).
    let bad_midhost = HostFakeSplitProfile::new(adpi_strategies::HostFakeSplitOptions {
        midhost: Some(TlsSplitPosition::SNI_EXT),
        ..default_hostfakesplit_options()
    })
    .expect("valid options");
    let bad_strategy = Strategy::new(
        StrategyId::new("tls_hostfakesplit"),
        StrategyProfile::HostFakeSplit(bad_midhost),
    );
    let ch_bytes = tcp_packet(&client_hello(TEST_SNI));
    let ch_view = PacketView::parse(&ch_bytes, &outbound_addr()).expect("parses");
    assert!(bad_strategy.apply(&ch_view).is_fail_open());
}

#[test]
fn seqovl_patterns_reassemble_exact_client_hello_for_extended_sizes() {
    use adpi_strategies::SeqOvlPattern;

    let payload = client_hello(TEST_SNI);
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    for seqovl in [480_usize, 568, 652, 664, 681] {
        for pattern in [
            SeqOvlPattern::Google,
            SeqOvlPattern::Iana,
            SeqOvlPattern::Stun,
            SeqOvlPattern::Zero,
        ] {
            for disorder in [false, true] {
                let profile = TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::SNI])
                    .expect("valid positions")
                    .with_desync(disorder, seqovl)
                    .expect("valid desync")
                    .with_seqovl_pattern(pattern)
                    .expect("valid pattern");
                let strategy = Strategy::new(
                    StrategyId::new("tls_split"),
                    StrategyProfile::TlsRecordSplit(profile),
                );
                let plan = strategy.apply(&view);
                assert!(
                    !plan.is_fail_open(),
                    "seqovl={seqovl} pattern={:?} disorder={disorder} must transform",
                    pattern
                );
                let reassembled = rfc9293_reassemble(&plan, SEQ, payload.len());
                assert_eq!(
                    reassembled, payload,
                    "seqovl={seqovl} pattern={:?} disorder={disorder} must reassemble identically",
                    pattern
                );
            }
        }
    }
}

#[test]
fn sniext_and_host_positions_resolve_with_deltas_and_reassemble() {
    let payload = client_hello(TEST_SNI);
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let info = adpi_packet::client_hello_info(&payload).expect("info");

    let cases = [
        ("sniext", info.sni_ext_offset),
        ("sniext+1", info.sni_ext_offset + 1),
        ("sniext+4", info.sni_ext_offset + 4),
        ("host", info.host_name_offset),
        ("host+3", info.host_name_offset + 3),
        ("host-2", info.host_name_offset - 2),
    ];

    for (name, expected_offset) in cases {
        let pos = TlsSplitPosition::from_name(name).expect("valid position");
        let profile = TlsRecordSplitProfile::with_positions(vec![pos]).expect("valid profile");
        assert_eq!(
            profile.boundaries(&payload),
            Some(vec![expected_offset]),
            "{name} boundary mismatch"
        );
        let strategy = Strategy::new(
            StrategyId::new("tls_split"),
            StrategyProfile::TlsRecordSplit(profile),
        );
        let plan = strategy.apply(&view);
        assert!(!plan.is_fail_open(), "{name} must split");
        let reassembled = rfc9293_reassemble(&plan, SEQ, payload.len());
        assert_eq!(reassembled, payload, "{name} reassembly mismatch");
    }
}

#[test]
fn seqovl_pattern_handles_u32_wraparound_and_rejects_above_max() {
    use adpi_strategies::{ProfileError, SeqOvlPattern};

    let payload = client_hello(TEST_SNI);
    let initial_seq = 100_u32;
    let mut packet = ipv4_header(payload.len());
    packet.extend_from_slice(&tcp_header(initial_seq));
    packet.extend_from_slice(&payload);
    fix_ipv4_checksum(&mut packet).expect("ipv4");
    fix_tcp_checksum(&mut packet).expect("tcp");
    let view = PacketView::parse(&packet, &outbound_addr()).expect("packet parses");

    let profile = TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::SNI])
        .expect("valid positions")
        .with_desync(false, 480)
        .expect("valid desync")
        .with_seqovl_pattern(SeqOvlPattern::Stun)
        .expect("valid pattern");
    let strategy = Strategy::new(
        StrategyId::new("tls_split_wrap"),
        StrategyProfile::TlsRecordSplit(profile),
    );
    let plan = strategy.apply(&view);
    assert!(!plan.is_fail_open());
    let reassembled = rfc9293_reassemble(&plan, initial_seq, payload.len());
    assert_eq!(reassembled, payload);

    // seqovl > MAX_SEQOVL must be rejected by the profile constructor.
    let err = TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::SNI])
        .expect("valid positions")
        .with_desync(false, TlsRecordSplitProfile::MAX_SEQOVL + 1)
        .unwrap_err();
    assert_eq!(err, ProfileError::SeqOvlTooLarge);
}

#[test]
fn hostfakesplit_md5_option_overflow_fails_open_and_auto_ttl_resolves() {
    use adpi_strategies::{ApplyContext, AutoTtl, HostFakeSplitProfile, OutPacketKind};

    let payload = client_hello(TEST_SNI);

    // Build a packet whose TCP options already fill 36 bytes (9 * 4-byte blocks)
    // so appending an 18-byte MD5 option overflows the 40-byte TCP option cap.
    let mut full_opts = vec![0x02, 0x04, 0x05, 0xb4]; // MSS (4)
    full_opts.extend_from_slice(&[0x04, 0x02, 0x01, 0x01]); // SACK perm + 2 NOPs (4)
    full_opts.extend_from_slice(&[0x08, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x01]); // TS (12)
    full_opts.extend_from_slice(&[0x05, 0x10]); // SACK block option (16 bytes total)
    full_opts.extend_from_slice(&[0xaa; 14]);
    assert_eq!(full_opts.len(), 36);

    let mut packet = vec![0_u8; 20];
    let total_len = u16::try_from(20 + 20 + full_opts.len() + payload.len()).expect("fits u16");
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&SRC_IP);
    packet[16..20].copy_from_slice(&DST_IP);
    let mut tcp = tcp_header(SEQ);
    tcp[12] = u8::try_from((20 + full_opts.len()) / 4).expect("fits") << 4;
    packet.extend_from_slice(&tcp);
    packet.extend_from_slice(&full_opts);
    packet.extend_from_slice(&payload);
    fix_ipv4_checksum(&mut packet).expect("ipv4");
    fix_tcp_checksum(&mut packet).expect("tcp");
    let view = PacketView::parse(&packet, &outbound_addr()).expect("packet parses");

    let md5_profile = HostFakeSplitProfile::new(adpi_strategies::HostFakeSplitOptions {
        tcp_md5: true,
        ..default_hostfakesplit_options()
    })
    .expect("valid profile");
    let md5_strategy = Strategy::new(
        StrategyId::new("hfs_md5_overflow"),
        StrategyProfile::HostFakeSplit(md5_profile),
    );
    assert!(
        md5_strategy.apply(&view).is_fail_open(),
        "tcp_md5 overflow past 40-byte TCP option area must fail open"
    );

    // auto_ttl resolves relative to server_hops.
    let auto_profile = HostFakeSplitProfile::new(adpi_strategies::HostFakeSplitOptions {
        ttl: 3,
        auto_ttl: Some(AutoTtl {
            delta: 3,
            min: 2,
            max: 16,
        }),
        ..default_hostfakesplit_options()
    })
    .expect("valid auto_ttl profile");
    let auto_strategy = Strategy::new(
        StrategyId::new("hfs_auto_ttl"),
        StrategyProfile::HostFakeSplit(auto_profile),
    );
    let base_bytes = tcp_packet(&payload);
    let base_view = PacketView::parse(&base_bytes, &outbound_addr()).expect("parses");
    let plan = auto_strategy.apply_with_context(
        &base_view,
        ApplyContext {
            server_hops: Some(10),
            injector_hops: None,
        },
    );
    assert!(!plan.is_fail_open());
    for fake in plan
        .outputs
        .iter()
        .filter(|o| o.kind == OutPacketKind::Fake)
    {
        let fview = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
        assert_eq!(fview.ipv4().ttl, 7, "10 hops - delta 3 = ttl 7");
    }
}
