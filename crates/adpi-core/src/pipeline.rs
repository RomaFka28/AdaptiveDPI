//! Сквозной pure pipeline: capture → classify → policy → transform → sink.
//!
//! Любая ошибка классификации, политики или преобразования оставляет исходный
//! пакет без изменений. Pipeline не знает о Windows, драйвере, сети и времени
//! ожидания: все порты приходят из traits, поэтому тесты полностью детерминированы.
//!
//! Классификация может собрать домен из нескольких TCP-сегментов. Первый полёт
//! outbound TLS:443 ClientHello удерживается ограниченно: сегменты не уходят на
//! провод, пока запись не собрана, а затем сообщение переписывается целиком с
//! корректными sequence numbers. Удержание не классифицирует пакеты и не
//! продлевает 60-мс дедлайн. Любой отказ выталкивает оригиналы в FIFO в порядке
//! захвата и делает поток Direct до конца рукопожатия; packet-level
//! `pipeline.fail_open.reassembled` остаётся для форм, которые не удалось
//! удержать или выпустить, а брошенные пересборки без packet decision считает
//! flow-level `pipeline.reassembly.abandoned`.
//!
//! Исходящий ClientHello привязывает handshake, а входящий ServerHello или RST
//! коррелируется по обратному FlowKey и pin TTL. Исход уходит в controller
//! ровно один раз. Входящий пакет всегда возвращается direct байт-в-байт:
//! разбор не может изменить, задержать или потерять его; pipeline не ставит
//! его в observation-очередь и не создаёт pin. Одна ретрансмиссия —
//! обычная потеря TCP; Timeout и Retransmit фиксируются только после
//! исчерпания pin TTL или ограниченного бюджета ретрансмиссий.
//!
//! Новый SYN с другим ISN на переиспользованном пятикортеже считается новым
//! соединением: запись flow, pin селектора и sticky-direct сбрасываются до
//! классификации. Pin старше flow_ttl сбрасывается даже тогда, когда запись
//! flow уже истекла; ретрансмиссия SYN с тем же ISN и свежим pin состояние
//! сохраняет.
//!
//! Паника policy controller или стратегии не разворачивает pipeline: пакет
//! уходит direct с причиной policy_panic/transform_panic и отдельным
//! fail-open счётчиком. Неудачный fallback считается отдельно от успешного
//! direct.
//!
//! Кэш resolver — резервный источник и применяется только к первому сегменту
//! данных, пока не начата пересборка. IP-литерал в Host или SNI и недоступный
//! wall clock исключают fallback: явный адрес важнее кэша, а без времени
//! свежесть записи неизвестна.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use adpi_model::{
    AuditCategory, AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketDirection,
    PacketRecord, StrategyId,
};
use adpi_packet::{
    build_icmp_port_unreachable, fix_ipv4_checksum, fix_tcp_checksum, fnv1a64,
    fragment_udp_datagram, pad_udp_datagram,
    quic::{
        is_quic_initial_header, parse_quic_initial, QuicCryptoFragment,
        QUIC_INITIAL_MIN_DATAGRAM_LEN, QUIC_VERSION_1, QUIC_VERSION_2,
    },
    tls::{
        client_hello_info, client_hello_record_len, extract_sni_from_partial_handshake,
        TLS_CONTENT_TYPE_HANDSHAKE,
    },
    PacketView, DEFAULT_IPV4_MTU, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST,
    TCP_FLAG_SYN, TCP_MIN_HEADER_LEN,
};
use adpi_strategies::{
    mss::limit_plan, quic_fake, voice_fake, wssize, ApplyContext, OutPacket, OutPacketKind,
    Strategy, StrategyProfile, TlsRecordSplitProfile, TransformPlan,
};

use crate::classify::{
    classify_by_ip_at, classify_udp_payload, segment_outcome, SegmentOutcome, UdpProtoClass,
    HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
};
pub use crate::decision::{PipelineConfig, PipelineStep};
use crate::decision::{UdpSilenceConfig, MIN_FLOW_TTL};
use crate::flow_table::{FlowEntry, FlowTable, FlowTableConfig, FlowUpdate};
use crate::health::{HealthLedger, TcpObservation};
use crate::metric_names::{
    CounterId, ADAPTER_FAIL_OPEN_METRIC, HANDSHAKE_FAILURE_METRIC, HANDSHAKE_LATENCY_METRIC,
    HANDSHAKE_SUCCESS_METRIC,
};
use crate::rules::RuleKey;
use crate::selection::TrafficAttribution;
use crate::traffic::TrafficLedger;
use crate::traits::{
    Clock, Controller, DomainResolver, FlowProbeOwnership, HandshakeOutcome, Metrics, PacketSink,
    PacketSource,
};
use crate::verdicts::{
    GoodputJudge, GoodputOutcome, GoodputTransport, RstOrigin, Verdict, VerdictState,
    DEFAULT_VERDICT_TTL,
};

/// Число байтов, достаточных для проверки framing одной TLS-записи.
const CLIENT_HELLO_PREFIX_LEN: usize = 9;
/// Destination port of the opt-in QUIC capture and UDP decoy branch.
const QUIC_PORT: u16 = 443;
/// Совпадает с жёстким пределом классификатора: дальнейшие фрагменты не
/// могут завершить пересборку, а значит не должны считаться безопасными.
const MAX_SEGMENTED_CLIENT_HELLO_FRAGMENTS: usize = 16;
/// Одна ретрансмиссия ClientHello — обычная потеря TCP-сегмента, а не признак
/// DPI. Отказом считается только повтор, дошедший до этого бюджета:
/// оригинал плюс две одинаковые ретрансмиссии.
const MAX_CLIENT_HELLO_RETRANSMITS: u8 = 2;
/// Минимальный интервал фоновой проверки истёкших pin'ов.
///
/// Реальный timeout равен pin TTL: для короткого TTL проверка идёт чаще, но
/// не чаще одного раза в эту границу. Скан ограничен `handshake_capacity`,
/// поэтому один проход в секунду не создаёт заметной нагрузки.
const HANDSHAKE_REAP_INTERVAL: Duration = Duration::from_secs(1);
/// Тип handshake-сообщения ServerHello (включая HelloRetryRequest).
const HANDSHAKE_SERVER_HELLO: u8 = 2;
/// Минимальная длина начала ServerHello: TLS record header и handshake header
/// с типом и длиной. Тело не разбирается.
const SERVER_HELLO_PREFIX_LEN: usize = 9;
/// TLS content type of application data (and of encrypted handshake in TLS 1.3).
const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
/// TLS content type of an alert record.
const TLS_CONTENT_TYPE_ALERT: u8 = 21;
/// Длина заголовка TLS-записи: тип, версия, длина.
const TLS_RECORD_HEADER_LEN: usize = 5;
/// MSS по умолчанию, когда SYN или SYN-ACK его не объявил.
///
/// 1460 — типичный payload Ethernet MTU без IPv4/TCP-заголовков. Значение
/// действует только для TCP-потоков 80/443, которые уже идут через стратегию;
/// без объявленного MSS сегментация ведёт себя как раньше.
pub const DEFAULT_MSS: usize = 1460;

/// Максимальное время удержания первого полёта segmented ClientHello.
///
/// Дедлайн считается от первого удержанного пакета и не продлевается
/// следующими сегментами: поток либо успевает собрать запись, либо
/// флашится unchanged.
const HELD_CLIENT_HELLO_TIMEOUT: Duration = Duration::from_millis(60);
/// Глобальный предел payload-байт, удержанных по всем потокам.
///
/// При превышении самый старый удерживаемый поток флашится полностью. Предел
/// защищает память процесса от всплеска соединений.
const MAX_HELD_BYTES: usize = 256 * 1024;
/// Сколько частей выпущенного ClientHello может попасть в FIFO одной пачкой.
///
/// Совпадает с пределом плана: 8 KiB ClientHello при минимальном MSS умещается
/// в меньшее число сегментов, но граница держит память и порядок явными.
const MAX_HELD_RELEASE_PIECES: usize = 64;

/// Состояние строго непрерывной пересборки одного TLS ClientHello.
///
/// Хранит только framing-префикс и границы сегментов: полный payload остаётся
/// в классификаторе и используется только для выбора стратегии. Любая дыра,
/// перестановка, повтор или перекрытие окончательно делает форму небезопасной.
#[derive(Debug)]
struct SegmentedClientHello {
    origin: u32,
    flow_first_seen: Duration,
    next_seq: u32,
    prefix: Vec<u8>,
    expected_len: Option<usize>,
    total_len: usize,
    fragments: usize,
    invalid: bool,
    last_seen: Duration,
    /// Сырые пакеты первого полёта, пока поток удерживается.
    held: Option<HeldClientHello>,
}

/// Один удержанный TCP-сегмент первого полёта ClientHello.
#[derive(Debug)]
struct HeldSegment {
    packet: PacketRecord,
    seq: u32,
    flags: u8,
    offset: usize,
    len: usize,
}

/// Удержанный первый полёт ClientHello в порядке захвата.
#[derive(Debug)]
struct HeldClientHello {
    segments: Vec<HeldSegment>,
    payload: Vec<u8>,
    started: Duration,
}

/// Параметры выпуска удержанного ClientHello.
struct HeldRelease<'a> {
    /// Границы split внутри первой TLS-записи; пусто — запись не делится.
    boundaries: &'a [usize],
    /// Обратный порядок выдачи кусков записи.
    disorder: bool,
    /// Перекрытие sequence между соседними кусками.
    seqovl: usize,
    /// MSS, которым ограничивается каждый кусок.
    mss: usize,
    /// Подделки fake-шага.
    fakes: Vec<OutPacket>,
}

/// Итог наблюдения сегмента для удерживаемого потока.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentedObserve {
    /// Поток не удерживается; решение остаётся обычному пути.
    Tracked,
    /// Сегмент добавлен, запись ещё не собрана.
    Held,
    /// Точная ретрансмиссия уже удержанного сегмента: байты не дублируются.
    Duplicate,
    /// Очередной сегмент завершил TLS-запись.
    Complete,
    /// Разрыв, перекрытие, флаг или предел: поток нужно флашнуть.
    Broken,
}

impl SegmentedClientHello {
    fn new(origin: u32, flow_first_seen: Duration, now: Duration) -> Self {
        Self {
            origin,
            flow_first_seen,
            next_seq: origin,
            prefix: Vec::new(),
            expected_len: None,
            total_len: 0,
            fragments: 0,
            invalid: false,
            last_seen: now,
            held: None,
        }
    }

    /// Начинает удержание с уже наблюдённого первого сегмента.
    fn start_hold(&mut self, packet: &PacketRecord, payload: &[u8], flags: u8, now: Duration) {
        self.held = Some(HeldClientHello {
            segments: vec![HeldSegment {
                packet: packet.clone(),
                seq: self.origin,
                flags,
                offset: 0,
                len: payload.len(),
            }],
            payload: payload.to_vec(),
            started: now,
        });
    }

    /// Возвращает объём удержанного payload.
    fn held_payload_len(&self) -> usize {
        self.held.as_ref().map_or(0, |held| held.payload.len())
    }

    /// Возвращает true, когда удержанный полёт покрывает первую TLS-запись
    /// целиком.
    ///
    /// Байты после объявленной длины записи — неизменяемый хвост (например,
    /// early data); они не входят в ClientHello, но остаются частью потока.
    fn held_ready(&self) -> bool {
        self.held.is_some()
            && !self.invalid
            && self
                .expected_len
                .is_some_and(|expected| self.total_len >= expected)
            && self
                .held
                .as_ref()
                .is_some_and(|held| held.payload.len() == self.total_len)
    }

    /// Наблюдает сегмент и, если поток удерживается, добавляет сырые байты.
    ///
    /// Точная ретрансмиссия (тот же seq, длина и байты) отбрасывается до
    /// проверки непрерывности, поэтому не инвалидирует удержание. Любое другое
    /// расхождение делает удержание небезопасным.
    fn observe(
        &mut self,
        packet: Option<&PacketRecord>,
        seq: u32,
        payload: &[u8],
        flags: u8,
        now: Duration,
    ) -> SegmentedObserve {
        self.last_seen = now;
        if payload.is_empty() {
            return if self.held.is_some() {
                SegmentedObserve::Duplicate
            } else {
                SegmentedObserve::Tracked
            };
        }
        if let Some(held) = &self.held {
            let duplicate = held.segments.iter().any(|segment| {
                segment.seq == seq
                    && segment.len == payload.len()
                    && held
                        .payload
                        .get(segment.offset..segment.offset + segment.len)
                        == Some(payload)
            });
            if duplicate {
                return SegmentedObserve::Duplicate;
            }
        }
        if self.invalid
            || flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0
            || self.fragments >= MAX_SEGMENTED_CLIENT_HELLO_FRAGMENTS
            || seq != self.next_seq
            || self.total_len.saturating_add(payload.len()) > MAX_HANDSHAKE_BYTES
        {
            self.invalid = true;
            return if self.held.is_some() {
                SegmentedObserve::Broken
            } else {
                SegmentedObserve::Tracked
            };
        }

        if self.prefix.len() < CLIENT_HELLO_PREFIX_LEN {
            let take = (CLIENT_HELLO_PREFIX_LEN - self.prefix.len()).min(payload.len());
            self.prefix.extend_from_slice(&payload[..take]);
        }
        if self.prefix.len() == CLIENT_HELLO_PREFIX_LEN && self.expected_len.is_none() {
            match client_hello_record_len(&self.prefix) {
                Ok(len) => self.expected_len = Some(len),
                Err(_) => {
                    self.invalid = true;
                    return if self.held.is_some() {
                        SegmentedObserve::Broken
                    } else {
                        SegmentedObserve::Tracked
                    };
                }
            }
        }

        let offset = self.total_len;
        let total_len = self.total_len.saturating_add(payload.len());
        self.total_len = total_len;
        self.next_seq = seq.wrapping_add(payload.len() as u32);
        self.fragments += 1;

        if let Some(held) = &mut self.held {
            let Some(packet) = packet else {
                self.invalid = true;
                return SegmentedObserve::Broken;
            };
            held.segments.push(HeldSegment {
                packet: packet.clone(),
                seq,
                flags,
                offset,
                len: payload.len(),
            });
            held.payload.extend_from_slice(payload);
            if !self.invalid
                && self
                    .expected_len
                    .is_some_and(|expected| self.total_len >= expected)
            {
                return SegmentedObserve::Complete;
            }
            return if self.invalid {
                SegmentedObserve::Broken
            } else {
                SegmentedObserve::Held
            };
        }
        SegmentedObserve::Tracked
    }

    fn is_safe(&self) -> bool {
        !self.invalid
            && self.fragments > 1
            && self
                .expected_len
                .is_some_and(|expected| self.total_len >= expected)
            && self.total_len <= MAX_HANDSHAKE_BYTES
    }
}

/// Идентичность одного отправленного TLS ClientHello для распознавания
/// ретрансмиссий.
///
/// Хранятся `seq`, длина и 64-битный fingerprint payload. Одного `seq` мало:
/// split-выход Task 13 начинается с того же sequence number, но имеет другую
/// длину и байты. Совпадение всех трёх полей означает повторную отправку того
/// же сегмента, а не выход стратегии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientHelloId {
    seq: u32,
    len: usize,
    fingerprint: u64,
    /// Время захвата оригинала. Ненулевое совпадение означает тот же самый
    /// захват (например, собственный output, вернувшийся в handle), а не
    /// новую отправку TCP.
    capture_timestamp: i64,
}

impl ClientHelloId {
    /// Возвращает идентичность только для целой одиночной TLS-записи
    /// ClientHello; пересобранный tail такой идентичности не имеет.
    fn from_segment(seq: u32, payload: &[u8], capture_timestamp: i64) -> Option<Self> {
        match client_hello_record_len(payload) {
            Ok(len) if len == payload.len() => Some(Self {
                seq,
                len: payload.len(),
                fingerprint: fingerprint(payload),
                capture_timestamp,
            }),
            _ => None,
        }
    }

    fn matches(&self, seq: u32, payload: &[u8], capture_timestamp: i64) -> bool {
        if self.capture_timestamp != 0 && self.capture_timestamp == capture_timestamp {
            // Тот же захват: это не новая отправка TCP. Так отсекается
            // собственный output стратегии, если драйвер вернул его в handle.
            return false;
        }
        self.seq == seq && self.len == payload.len() && self.fingerprint == fingerprint(payload)
    }
}

/// FNV-1a: компактный fingerprint без внешних зависимостей.
fn fingerprint(bytes: &[u8]) -> u64 {
    fnv1a64(bytes)
}

/// Ожидающий ответа handshake с доказательством для observer'а.
struct PendingHandshake {
    /// Момент первого ClientHello: от него считаются latency и timeout.
    first_seen: Duration,
    /// Момент последнего пакета pinned-потока.
    last_seen: Duration,
    /// Ключ состояния селектора, зафиксированный вместе с pin.
    ///
    /// Variant distinguishes a real domain from an IPv4 rule, so a late
    /// outcome can never be applied to a same-named domain.
    key: RuleKey,
    strategy: StrategyId,
    /// Наблюдается ли handshake. Только TLS: HTTP pin сохраняет прежнюю
    /// семантику без ServerHello и без timeout-исхода.
    observes: bool,
    /// Идентичность одиночного ClientHello; None для пересобранного tail.
    client_hello: Option<ClientHelloId>,
    /// Сколько раз exact-сегмент ClientHello был отправлен повторно.
    retransmits: u8,
    /// Владение пробами, зафиксированное при создании handshake.
    probe_ownership: FlowProbeOwnership,
    network_generation: u64,
}

impl PendingHandshake {
    fn new(
        now: Duration,
        key: RuleKey,
        strategy: StrategyId,
        observes: bool,
        client_hello: Option<ClientHelloId>,
        probe_ownership: FlowProbeOwnership,
        network_generation: u64,
    ) -> Self {
        Self {
            first_seen: now,
            last_seen: now,
            key,
            strategy,
            observes,
            client_hello,
            retransmits: 0,
            probe_ownership,
            network_generation,
        }
    }

    fn is_stale(&self, now: Duration, ttl: Duration) -> bool {
        // Timeout наблюдаемого handshake отсчитывается от ClientHello, а не от
        // последнего пакета: иначе ретрансмиссия бесконечно продлевала бы
        // ожидание и скрывала отказ. HTTP pin сохраняет прежний last_seen.
        let anchor = if self.observes {
            self.first_seen
        } else {
            self.last_seen
        };
        now.saturating_sub(anchor) >= ttl
    }

    /// Учитывает точную повторную отправку ClientHello.
    ///
    /// Возвращает true, когда исчерпан ограниченный бюджет ретрансмиссий.
    /// Split-выходы и пересобранный tail не совпадают по seq/len/fingerprint,
    /// поэтому не считаются ретрансмиссией.
    fn note_retransmission(&mut self, seq: u32, payload: &[u8], capture_timestamp: i64) -> bool {
        let Some(client_hello) = &self.client_hello else {
            return false;
        };
        if !client_hello.matches(seq, payload, capture_timestamp) {
            return false;
        }
        self.retransmits = self.retransmits.saturating_add(1);
        self.retransmits >= MAX_CLIENT_HELLO_RETRANSMITS
    }
}

/// Outcome of inspecting one captured UDP datagram for QUIC handling.
struct QuicOutcome {
    kind: QuicKind,
    /// The SNI was assembled from more than one Initial datagram.
    reassembled: bool,
    /// Flow key and packet number to record once at least one decoy reaches the sink.
    dedup: Option<(QuicFlowKey, u64)>,
}

impl QuicOutcome {
    fn simple(kind: QuicKind) -> Self {
        Self {
            kind,
            reassembled: false,
            dedup: None,
        }
    }
}

/// Outcome of delivering a burst of UDP decoy datagrams to the sink.
enum UdpFakeDelivery {
    /// Every decoy datagram in the burst was accepted by the sink.
    All,
    /// At least one decoy datagram reached the sink before a failure or panic.
    Partial,
    /// Zero decoy datagrams reached the sink (the first send failed or panicked).
    None,
}

enum QuicKind {
    /// The datagram is not a decryptable QUIC v1 Initial.
    NotInitial,
    /// A decrypted Initial without a usable SNI.
    NoSni,
    /// A decrypted Initial whose SNI the allowlist does not cover.
    NotAllowed,
    /// An allowlisted SNI for which the fake builder produced nothing.
    FakeEmpty,
    /// An allowlisted SNI with ready fake datagrams.
    Fakes(Vec<OutPacket>),
    /// An allowlisted SNI rejected silently so the browser falls back to TCP.
    Drop,
    /// An allowlisted SNI rejected with an inbound ICMPv4 Port Unreachable packet.
    IcmpUnreachable,
    /// This flow already got a fake for this packet number; stay direct.
    Faked,
}

/// Что входящий пакет доказывает об ожидающем handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InboundEvidence {
    ServerHello,
    Reset,
}

impl InboundEvidence {
    fn outcome(self) -> HandshakeOutcome {
        match self {
            Self::ServerHello => HandshakeOutcome::Success,
            Self::Reset => HandshakeOutcome::Reset,
        }
    }
}

/// Внутренняя ошибка одной отправки: отказ sink или его паника.
enum DeliveryError<SinkError> {
    /// Sink вернул ошибку.
    Failed(SinkError),
    /// Sink запаниковал; значение ошибки недоступно.
    Panicked,
}

/// Причина аудита: стратегия не изменила пакет и он ушёл direct.
pub const REASON_TRANSFORM_FAIL_OPEN: &str = "transform_fail_open";
/// Причина аудита: sink не принял результат преобразования.
pub const REASON_TRANSFORM_SINK_ERROR: &str = "transform_sink_error";
/// Причина аудита: домен получен пересборкой, преобразование пакета недоступно.
pub const REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED: &str = "transform_unavailable_reassembled";
/// Причина аудита: ClientHello-relative split point уже находится в отправленном префиксе.
pub const REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED_PREFIX: &str =
    "transform_unavailable_reassembled_prefix";
/// Причина аудита: выход стратегии не удалось уложить в MSS потока.
pub const REASON_TRANSFORM_SEGMENTATION: &str = "transform_segmentation_fail_open";
/// Причина аудита: стратегия применена.
pub const REASON_STRATEGY_APPLIED: &str = "strategy_applied";
/// Причина аудита: безопасно разделён только последний фрагмент ClientHello.
pub const REASON_STRATEGY_APPLIED_REASSEMBLED: &str = "strategy_applied_reassembled_tail";
/// Причина аудита: стратегия применена как ограниченная проба.
pub const REASON_STRATEGY_PROBE: &str = "strategy_probe";
/// Причина аудита: проба разделила только последний фрагмент ClientHello.
pub const REASON_STRATEGY_PROBE_REASSEMBLED: &str = "strategy_probe_reassembled_tail";
/// Причина аудита: policy controller запаниковал.
pub const REASON_POLICY_PANIC: &str = "policy_panic";
/// Причина аудита: IP-решение policy относится к другому адресу.
pub const REASON_POLICY_KEY_MISMATCH: &str = "policy_key_mismatch";
/// Причина аудита: стратегия преобразования запаниковала.
pub const REASON_TRANSFORM_PANIC: &str = "transform_panic";
/// Счётчик ошибок источника.
pub const METRIC_SOURCE_ERRORS: &str = "pipeline.source_errors";

/// Captured outbound UDP/443 datagrams while QUIC handling is enabled.
pub const METRIC_UDP_CAPTURED: &str = "pipeline.udp.captured";
/// Datagrams that decrypted as a QUIC v1 Initial.
pub const METRIC_UDP_INITIAL: &str = "pipeline.udp.initial";
/// Datagrams whose allowlisted SNI produced fakes and then the replacement.
///
/// Counted when the fakes are followed by a delivered replacement: the whole
/// original or both IPv4 fragments. A fallback that delivers the original
/// after the first fragment was rejected is fail-open, not a transform, and a
/// failed delivery is a sink error.
pub const METRIC_UDP_TRANSFORMED: &str = "pipeline.udp.transformed";
/// Captured datagrams whose Initial decrypted but carried no usable SNI.
///
/// Chrome splits the ClientHello over several Initial datagrams; this counter
/// shows when even the prefix parse did not reach the name.
pub const METRIC_UDP_NO_SNI: &str = "pipeline.udp.no_sni";
/// Initials whose SNI is not covered by the allowlist.
pub const METRIC_UDP_NOT_ALLOWED: &str = "pipeline.udp.not_allowed";
/// Allowlisted Initials for which no fake datagram could be built.
pub const METRIC_UDP_FAKE_EMPTY: &str = "pipeline.udp.fake_empty";
/// TLS ClientHello messages carrying the Encrypted Client Hello (`0xfe0d`) extension.
pub const METRIC_TLS_ECH_SEEN: &str = "tls_ech_seen";
/// Initials whose SNI was assembled from several CRYPTO datagrams.
pub const METRIC_UDP_REASSEMBLED: &str = "pipeline.udp.reassembled";
/// Initials replaced on the wire by two IPv4 fragments; a split that cannot be
/// built, or whose first fragment is rejected, falls back to the whole original
/// and is not counted here. A rejected second fragment is a sink error.
pub const METRIC_UDP_FRAGMENTED: &str = "pipeline.udp.fragmented";

/// How long buffered CRYPTO fragments stay valid without a new datagram.
const QUIC_FRAGMENT_TTL: Duration = Duration::from_secs(2);
/// How long one flow remembers which Initial it faked last.
///
/// Longer than the fragment TTL on purpose: a delayed retransmission of the
/// same Initial packet must not repeat the burst, while a new handshake
/// attempt with a fresh packet number does, and a new connection on the same
/// five-tuple after this idle gap starts clean.
const QUIC_FLOW_TTL: Duration = Duration::from_secs(60);
/// Maximum number of flows whose CRYPTO stream is buffered.
const MAX_QUIC_FLOWS: usize = 256;
/// Minimum interval between full TTL sweeps when `quic_flows` is at capacity.
const QUIC_FULL_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum CRYPTO bytes kept per flow.
const MAX_QUIC_CRYPTO_BYTES: usize = 8 * 1024;
/// Maximum CRYPTO fragments kept per flow.
const MAX_QUIC_FRAGMENTS: usize = 16;

/// Stack-allocated QUIC destination connection ID (RFC 9000 caps length at 20 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct QuicDcid {
    len: u8,
    bytes: [u8; 20],
}

impl QuicDcid {
    /// Builds a stack-allocated DCID from wire bytes, rejecting lengths above 20 bytes.
    fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() > 20 {
            return None;
        }
        let len = u8::try_from(slice.len()).ok()?;
        let mut bytes = [0u8; 20];
        bytes[..slice.len()].copy_from_slice(slice);
        Some(Self { len, bytes })
    }
}

/// Stack-allocated key isolating QUIC Initial reassembly and deduplication by
/// 5-tuple, QUIC version, and destination connection ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct QuicFlowKey {
    flow: FlowKey,
    version: u32,
    dcid: QuicDcid,
}

/// Bounded reassembly of one QUIC flow's CRYPTO stream.
///
/// Chrome splits the ClientHello over several Initial datagrams, so the SNI is
/// often absent from the first one. Fragments are buffered per flow, the
/// contiguous prefix from offset zero is rebuilt on demand, and the entry is
/// dropped by TTL or when the bounds above are reached.
struct QuicReassembly {
    fragments: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
    last_seen: Duration,
    /// Packet number of the Initial that last triggered a fake burst.
    ///
    /// A retransmission repeats the packet number, so it stays direct. A new
    /// handshake attempt carries a fresh number and earns its own burst.
    ///
    /// Only the last number is kept: an older duplicate that arrives after a
    /// newer burst is faked again. The original is still delivered once, so the
    /// cost is one extra decoy burst, never a lost handshake.
    last_faked_pn: Option<u64>,
}

impl QuicReassembly {
    fn new(now: Duration) -> Self {
        Self {
            fragments: BTreeMap::new(),
            bytes: 0,
            last_seen: now,
            last_faked_pn: None,
        }
    }

    fn insert(&mut self, fragment: &QuicCryptoFragment) -> bool {
        let previous_len = self.fragments.get(&fragment.offset).map(Vec::len);
        let added = fragment
            .data
            .len()
            .saturating_sub(previous_len.unwrap_or(0));
        if added == 0
            || (previous_len.is_none() && self.fragments.len() >= MAX_QUIC_FRAGMENTS)
            || self.bytes.saturating_add(added) > MAX_QUIC_CRYPTO_BYTES
            || self.conflicts_with(fragment)
        {
            return false;
        }
        self.bytes += added;
        if let Some(data) = self.fragments.get_mut(&fragment.offset) {
            data.extend_from_slice(&fragment.data[data.len()..]);
        } else {
            self.fragments
                .insert(fragment.offset, fragment.data.clone());
        }
        true
    }

    fn conflicts_with(&self, fragment: &QuicCryptoFragment) -> bool {
        self.fragments.get(&fragment.offset).is_some_and(|data| {
            let overlap = data.len().min(fragment.data.len());
            data[..overlap] != fragment.data[..overlap]
        })
    }

    fn has_conflicting_repeats(fragments: &[QuicCryptoFragment]) -> bool {
        if fragments.len() < 2 {
            return false;
        }

        let mut prefixes = BTreeMap::<u64, &[u8]>::new();
        for fragment in fragments {
            let longest = prefixes.entry(fragment.offset).or_default();
            if fragment.data.starts_with(longest) {
                *longest = &fragment.data;
            } else if !longest.starts_with(&fragment.data) {
                return true;
            }
        }
        false
    }

    /// Rebuilds the contiguous prefix that starts at offset zero.
    fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut next = 0u64;
        for (offset, data) in &self.fragments {
            if *offset > next {
                break;
            }
            let Some(end) = offset.checked_add(data.len() as u64) else {
                break;
            };
            if end <= next {
                continue;
            }
            let start = usize::try_from(next - offset).unwrap_or(usize::MAX);
            if let Some(tail) = data.get(start..) {
                out.extend_from_slice(tail);
                next = end;
            }
        }
        out
    }
}
/// Datagrams whose original was delivered unchanged: no Initial, no SNI, an
/// unknown domain, a fake burst abandoned before delivery, or a requested
/// fragmentation that could not be built.
///
/// The counter is raised before the direct retry, so a failed retry can still
/// leave it set and the sink counters describe that failure. A fake burst that
/// was followed by a failed original delivery may already have reached the
/// wire, so it is not evidence that the datagram stayed untouched.
pub const METRIC_UDP_FAIL_OPEN: &str = "pipeline.udp.fail_open";
/// Outbound UDP datagrams classified as STUN.
pub const METRIC_UDP_CLASS_STUN: &str = "pipeline.udp.class.stun";
/// Outbound UDP datagrams classified as Discord IP discovery.
pub const METRIC_UDP_CLASS_DISCORD_DISCOVERY: &str = "pipeline.udp.class.discord_ip_discovery";
/// Outbound UDP datagrams classified as RakNet offline handshake/ping.
pub const METRIC_UDP_CLASS_RAKNET: &str = "pipeline.udp.class.raknet";
/// First inbound server reply observed on a classified `udp_voice` flow.
pub const METRIC_UDP_VOICE_REPLY: &str = "pipeline.udp.voice_reply";
/// Synthetic inbound ICMPv4 Port Unreachable packets emitted for `udp_silence`.
pub const METRIC_UDP_SILENCE_ICMP_SENT: &str = "pipeline.udp.silence_icmp_sent";

/// Individual fake datagrams accepted by the sink.
pub const METRIC_UDP_FAKE_SENT: &str = "pipeline.udp.fake_sent";

/// Счётчик обработанных захваченных пакетов.
pub const METRIC_PACKETS: &str = "pipeline.packets";
/// Счётчик успешно доставленных пакетов без изменений.
///
/// Отправка, завершившаяся ошибкой или паникой sink, сюда не входит.
pub const METRIC_DIRECT: &str = "pipeline.direct";
/// Счётчик применённых планов преобразования.
pub const METRIC_INJECTED: &str = "pipeline.injected";
/// Счётчик ошибок sink.
pub const METRIC_SINK_ERRORS: &str = "pipeline.sink_errors";
/// Счётчик паник sink; пакет при этом не теряется молча.
pub const METRIC_SINK_PANICS: &str = "pipeline.sink_panics";
/// Счётчик очереди доставки, брошенной при уже закрытом handle.
///
/// Считает все элементы `pending_delivery` — `Original` после fail-open
/// флаша и `Rewritten` выходы стратегии, — которые уже некому отдать, когда
/// цикл останавливается. Исходный захваченный пакет адаптер переинжектирует
/// при закрытии, поэтому это не счётчик потерянных захватов.
///
/// Не складывать с `pipeline.sink_errors`: тот считает неудачные попытки
/// доставки, а этот — очередь, брошенную при закрытии. Их сумма не является
/// числом потерянных пакетов и на дашборде должна читаться отдельно.
/// Counts queued deliveries abandoned when the packet loop stops.
///
/// The queue is dropped on every exit (sink error with a closed handle, normal
/// stop, fatal source error, panic), so this is not a lost-capture counter:
/// the adapter re-injects the original capture when the handle closes. After a
/// **partial** delivery, though, the successful output already removed the
/// capture from the adapter queue, so a dropped tail can be real payload loss.
/// Do not add this to `pipeline.sink_errors` as one loss figure: that counter
/// counts failed attempts.
pub const METRIC_DELIVERY_DROPPED: &str = "pipeline.delivery.dropped";
/// Счётчик паник clock.
pub const METRIC_CLOCK_ERRORS: &str = "pipeline.clock_errors";
/// Счётчик ошибок разбора захваченного пакета.
pub const METRIC_PARSE_ERRORS: &str = "pipeline.parse_errors";
/// Счётчик пакетов, отправленных direct из-за sticky-решения потока.
pub const METRIC_STICKY_DIRECT: &str = "pipeline.sticky_direct";
/// Счётчик пакетов, отправленных direct после исчерпания лимита осмотра.
///
/// Сюда попадают только сегменты уже решённого потока (`max_data_packets` > 0):
/// классификация, resolver, controller и стратегия для них не вызываются.
pub const METRIC_FAST_DIRECT: &str = "pipeline.fast_direct";
/// Счётчик переполнения таблицы потоков.
pub const METRIC_FLOW_OVERFLOW: &str = "pipeline.flow_overflow";
/// Счётчик превышений бюджета классификации.
pub const METRIC_TIME_BUDGET_EXCEEDED: &str = "pipeline.time_budget_exceeded";
/// Счётчик отказов привязать handshake из-за жёсткого предела.
pub const METRIC_HANDSHAKE_OVERFLOW: &str = "pipeline.handshake_overflow";
/// Счётчик решений controller со ссылкой на отсутствующую стратегию.
pub const METRIC_UNKNOWN_STRATEGY: &str = "pipeline.unknown_strategy";
/// Счётчик сбросов пятикортежа новым SYN (другой ISN или просроченный pin).
pub const METRIC_FLOW_REUSE: &str = "pipeline.flow_reuse";
/// Суммарный счётчик попыток fail-open.
///
/// Считает пакеты, для которых преобразование не удалось, было недоступно или
/// внутренний этап запаниковал. Осознанный direct (maintenance, нет домена,
/// прямой вердикт policy, timeout, переполнение) сюда не входит. Попытки, в
/// которых fallback-оригинал тоже не доставлен, дополнительно считает
/// METRIC_FAIL_OPEN_FAILED. Доставленные попытки отдельно считает
/// ADAPTER_FAIL_OPEN_METRIC — типизированное поле снимка.
pub const METRIC_FAIL_OPEN: &str = "pipeline.fail_open";
/// Fail-open из-за того, что стратегия вернула неизменённый пакет.
pub const METRIC_FAIL_OPEN_TRANSFORM: &str = "pipeline.fail_open.transform";
/// Fail-open из-за ошибки или паники sink.
pub const METRIC_FAIL_OPEN_SINK: &str = "pipeline.fail_open.sink";
/// Packet-level fail-open: домен получен пересборкой, но преобразование
/// конкретного пакета недоступно. Не включает незавершённые потоки.
pub const METRIC_FAIL_OPEN_REASSEMBLED: &str = "pipeline.fail_open.reassembled";
/// Flow-level счётчик незавершённых/брошенных пересборок без packet decision.
///
/// Каждая abandoned reassembly считается ровно один раз при TTL, shutdown или
/// reuse. Этот счётчик не входит в `pipeline.fail_open` и `adapter.fail_open`.
pub const METRIC_REASSEMBLY_ABANDONED: &str = "pipeline.reassembly.abandoned";
/// Пакеты, вынутые из обычного пути и удержанные до сборки ClientHello.
pub const METRIC_REASSEMBLY_HELD: &str = "pipeline.reassembly.held";
/// Пакеты, выпущенные успешным переписыванием удержанного ClientHello.
pub const METRIC_REASSEMBLY_RELEASED: &str = "pipeline.reassembly.released";
/// Пакеты, выпущенные неизменными при fail-open флаше удержания.
pub const METRIC_REASSEMBLY_FLUSHED: &str = "pipeline.reassembly.flushed";
/// Байты после первой TLS-записи, выпущенные неизменным хвостом.
///
/// Считается один раз на выпущенный поток по числу байт после первой записи
/// (early data или вторая запись в том же сегменте), а не по числу частей.
pub const METRIC_REASSEMBLY_TAIL_BYTES: &str = "pipeline.reassembly.tail_bytes";
/// Fail-open из-за паники policy controller.
pub const METRIC_FAIL_OPEN_POLICY_PANIC: &str = "pipeline.fail_open.policy_panic";
/// Fail-open из-за IP-решения policy с ключом другого адреса.
pub const METRIC_FAIL_OPEN_POLICY_KEY_MISMATCH: &str = "pipeline.fail_open.policy_key_mismatch";
/// Fail-open из-за паники стратегии преобразования.
pub const METRIC_FAIL_OPEN_TRANSFORM_PANIC: &str = "pipeline.fail_open.transform_panic";
/// Fail-open из-за того, что выход стратегии не удалось уложить в MSS.
pub const METRIC_FAIL_OPEN_SEGMENTATION: &str = "pipeline.fail_open.segmentation";
/// Fail-open попытка, в которой оригинал не удалось доставить.
pub const METRIC_FAIL_OPEN_FAILED: &str = "pipeline.fail_open.failed";

/// Один пакет из внутренней FIFO доставки.
#[derive(Debug)]
enum PendingDelivery {
    /// Оригинал, снятый с обычного пути или выпущенный из удержания.
    ///
    /// `flushed` входит в `pipeline.reassembly.flushed` только для fail-open
    /// флаша: обычный Direct-переход счётчик не трогает. `fail_open` стоит
    /// ровно на последнем пакете fail-open флаша, чтобы adapter.fail_open и
    /// pipeline.fail_open.failed считались по фактической доставке.
    Original {
        packet: PacketRecord,
        flushed: bool,
        fail_open: Option<&'static str>,
    },
    /// Кусок выпущенного ClientHello; index — сколько кусков плана уже
    /// доставлено до этого. Он же даёт точный SinkDelivery::Partial при сбое.
    ///
    /// `fakes` несёт подделки fake-профиля, которые уходят перед первым
    /// куском: они не заменяют реальные байты и не занимают отдельный шаг
    /// FIFO.
    Rewritten {
        flow: FlowKey,
        output: OutPacket,
        original: PacketRecord,
        index: usize,
        fakes: Vec<OutPacket>,
    },
}

/// Степень доставки перед ошибкой sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkDelivery {
    /// Не доставлен ни original, ни реальный output.
    None,
    /// Доставлено указанное число реальных outputs до ошибки.
    Partial(usize),
}

/// Ошибка capture/sink.
#[derive(Debug)]
pub enum PipelineError<SourceError, SinkError> {
    /// Источник не смог доставить пакет; захваченного пакета нет.
    Source(SourceError),
    /// Sink не принял пакет; delivery показывает, что уже ушло в сеть.
    Sink {
        /// Исходная ошибка sink.
        error: SinkError,
        /// Фактически доставленные реальные пакеты.
        delivery: SinkDelivery,
    },
    /// Sink запаниковал: доставка не подтверждена, но pipeline не развернулся.
    ///
    /// Отдельный вариант нужен потому, что паника не даёт значения SinkError;
    /// вызывающая сторона обязана обработать её так же, как отказ доставки.
    SinkPanic {
        /// Фактически доставленные реальные пакеты.
        delivery: SinkDelivery,
    },
}

impl<SourceError, SinkError> fmt::Display for PipelineError<SourceError, SinkError>
where
    SourceError: fmt::Display,
    SinkError: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(error) => write!(f, "packet source failed: {error}"),
            Self::Sink { error, delivery } => {
                write!(f, "packet sink failed ({delivery:?}): {error}")
            }
            Self::SinkPanic { delivery } => write!(f, "packet sink panicked ({delivery:?})"),
        }
    }
}

impl<SourceError, SinkError> std::error::Error for PipelineError<SourceError, SinkError>
where
    SourceError: std::error::Error + 'static,
    SinkError: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            Self::Sink { error, .. } => Some(error),
            Self::SinkPanic { .. } => None,
        }
    }
}

/// Чистый обработчик захваченных пакетов.
pub struct Pipeline<Source, Sink, Time, Counters, Resolver, Policy> {
    config: PipelineConfig,
    source: Source,
    sink: Sink,
    clock: Time,
    metrics: Counters,
    resolver: Resolver,
    controller: Policy,
    flows: FlowTable,
    /// Bounded пассивный ledger наблюдений; решения не принимает.
    health: HealthLedger,
    /// P2-свидетельства и вердикты; pipeline только кормит события, решения
    /// принимает селектор.
    verdicts: VerdictState,
    /// Post-hello counters aggregated by `(rule, IP, strategy)`.
    ///
    /// Observability only: selection and verdict code never read it.
    traffic: TrafficLedger,
    /// Последнее опубликованное значение счётчика поздних событий.
    last_late_events: u64,
    direct_flows: HashMap<FlowKey, DirectFlow>,
    pending_handshakes: HashMap<FlowKey, PendingHandshake>,
    network_generation: u64,
    /// Exact strategy profile captured for each active flow pin.
    ///
    /// A same-id strategy reconfiguration must not change the transform of a
    /// flow that is already pinned. The `Arc` keeps the old immutable profile
    /// alive until the pin is released; new flows resolve from the current
    /// config. Capturing and sharing a pin costs one refcount bump, not a
    /// deep `Strategy` clone.
    pinned_strategies: HashMap<FlowKey, Arc<Strategy>>,
    /// Strategy ids kept in the registry only because a pin snapshot needs
    /// them. They are removed as soon as the last such pin is released.
    retained_strategies: HashSet<StrategyId>,
    segmented_client_hellos: HashMap<FlowKey, SegmentedClientHello>,
    /// Пакеты, которые нужно доставить раньше следующего чтения источника.
    ///
    /// Порядок внутри потока совпадает с порядком захвата. run_next снимает
    /// ровно один элемент за вызов, поэтому один пакет никогда не превращает
    /// один вызов в пачку.
    pending_delivery: VecDeque<PendingDelivery>,
    /// Суммарный payload-объём удержанных потоков.
    held_bytes: usize,
    /// Число потоков с активным удержанием первого полёта.
    held_count: usize,
    /// Дедлайны удержаний в порядке возрастания (время, затем ключ).
    ///
    /// Устаревшие записи — снятое удержание или заменённый дедлайн —
    /// отбрасываются при чтении вершины; счётчик не зависит от их числа.
    held_deadlines: BinaryHeap<Reverse<(Duration, FlowKey)>>,
    /// Bounded CRYPTO reassembly for opt-in QUIC Initials, keyed by flow, version, and DCID.
    quic_flows: HashMap<QuicFlowKey, QuicReassembly>,
    /// Last instant a full TTL sweep ran on `quic_flows` when at capacity.
    last_quic_full_prune: Option<Duration>,
    /// Optional rate-limited synthetic ICMP Port Unreachable policy for `udp_silence`.
    udp_silence: Option<UdpSilenceConfig>,
    /// Per-flow outbound/inbound activity for `udp_silence` detection.
    udp_silence_flows: HashMap<FlowKey, UdpSilenceState>,
    /// Last instant a full TTL sweep ran on `udp_silence_flows` when at capacity.
    last_udp_silence_prune: Option<Duration>,
    /// Bounded per-flow goodput judges for TCP streams (`own_collapse`).
    goodput_flows: HashMap<FlowKey, GoodputEntry>,
    /// Last instant a full TTL sweep ran on `goodput_flows` when at capacity.
    last_goodput_prune: Option<Duration>,
    /// Последний фоновый проход timeout-проверки.
    last_handshake_reap: Option<Duration>,
    /// Последний периодический maintenance-проход packet loop.
    ///
    /// Отдельный от `last_handshake_reap`: пакеты с интервалом не меньше
    /// cadence освежали бы пер-packet instant на каждом пакете, и
    /// периодический проход никогда не был бы due.
    last_maintenance_prune: Option<Duration>,
    /// Test-only: the next strategy transform panics before `apply`.
    ///
    /// Debug builds only; production release binaries have no field and no
    /// method to set it.
    #[cfg(debug_assertions)]
    test_transform_panic: bool,
    paused: bool,
    shutdown: bool,
}

/// Upper bound on tracked TCP flows for `GoodputJudge`.
const MAX_GOODPUT_FLOWS: usize = 4_096;

/// Per-flow goodput tracker entry with idle timestamp and optional rule key.
#[derive(Clone, Debug)]
struct GoodputEntry {
    judge: GoodputJudge,
    last_seen: Duration,
    rule: Option<RuleKey>,
}

/// Per-flow activity tracker used by rate-limited `udp_silence` detection.
#[derive(Clone, Copy, Debug)]
struct UdpSilenceState {
    first_outbound_at: Duration,
    last_seen: Duration,
    last_reply_at: Option<Duration>,
    outbound_packets: u32,
    icmp_sent_count: u32,
    last_icmp_sent_at: Option<Duration>,
}

/// Sticky-direct решение потока до истечения TTL.
#[derive(Clone, Copy, Debug)]
struct DirectFlow {
    /// Момент, до которого поток остаётся direct.
    until: Duration,
    /// Наблюдённый origin (ISN+1); новый SYN с другим origin сбрасывает запись.
    origin: Option<u32>,
}

impl<Source, Sink, Time, Counters, Resolver>
    Pipeline<Source, Sink, Time, Counters, Resolver, DirectController>
where
    Source: PacketSource,
    Sink: PacketSink,
    Time: Clock,
    Counters: Metrics,
    Resolver: DomainResolver,
{
    /// Создаёт pipeline с безопасным Direct controller.
    pub fn new(
        config: PipelineConfig,
        source: Source,
        sink: Sink,
        clock: Time,
        metrics: Counters,
        resolver: Resolver,
    ) -> Pipeline<Source, Sink, Time, Counters, Resolver, DirectController> {
        let config = config.sanitized();
        let udp_silence = config.udp_silence.map(UdpSilenceConfig::sanitized);
        let flows = FlowTable::new(FlowTableConfig::new(config.flow_capacity, config.flow_ttl));
        Pipeline {
            config,
            source,
            sink,
            clock,
            metrics,
            resolver,
            controller: DirectController,
            flows,
            health: HealthLedger::new(),
            verdicts: VerdictState::new(),
            traffic: TrafficLedger::new(crate::traffic::DEFAULT_TRAFFIC_CELLS),
            last_late_events: 0,
            direct_flows: HashMap::new(),
            pending_handshakes: HashMap::new(),
            network_generation: 0,
            pinned_strategies: HashMap::new(),
            retained_strategies: HashSet::new(),
            segmented_client_hellos: HashMap::new(),
            pending_delivery: VecDeque::new(),
            held_bytes: 0,
            held_count: 0,
            held_deadlines: BinaryHeap::new(),
            quic_flows: HashMap::new(),
            last_quic_full_prune: None,
            udp_silence,
            udp_silence_flows: HashMap::new(),
            last_udp_silence_prune: None,
            goodput_flows: HashMap::new(),
            last_goodput_prune: None,
            last_handshake_reap: None,
            last_maintenance_prune: None,
            #[cfg(debug_assertions)]
            test_transform_panic: false,
            paused: false,
            shutdown: false,
        }
    }
}

impl<Source, Sink, Time, Counters, Resolver, Policy>
    Pipeline<Source, Sink, Time, Counters, Resolver, Policy>
where
    Source: PacketSource,
    Sink: PacketSink,
    Time: Clock,
    Counters: Metrics,
    Resolver: DomainResolver,
    Policy: Controller,
{
    /// Test-only seam: the next strategy transform panics.
    ///
    /// Debug builds only. The process-level fail-open test uses it to drive
    /// the real transform-panic handler through the production composition
    /// without adding a configurable panicking strategy profile. Release
    /// binaries do not contain the field or this method.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_transform_panic(mut self) -> Self {
        self.test_transform_panic = true;
        self
    }

    /// Enables rate-limited synthetic ICMP Port Unreachable on stuck QUIC/UDP flows.
    #[must_use]
    pub fn with_udp_silence(mut self, config: UdpSilenceConfig) -> Self {
        self.udp_silence = Some(config.sanitized());
        self
    }

    /// Updates or disables the `udp_silence` synthetic ICMP policy.
    pub fn set_udp_silence(&mut self, config: Option<UdpSilenceConfig>) {
        self.udp_silence = config.map(UdpSilenceConfig::sanitized);
        if self.udp_silence.is_none() {
            self.udp_silence_flows.clear();
        }
    }

    /// Заменяет controller политики выбора стратегии.
    pub fn with_controller<NewPolicy: Controller>(
        self,
        controller: NewPolicy,
    ) -> Pipeline<Source, Sink, Time, Counters, Resolver, NewPolicy> {
        Pipeline {
            config: self.config,
            source: self.source,
            sink: self.sink,
            clock: self.clock,
            metrics: self.metrics,
            resolver: self.resolver,
            controller,
            flows: self.flows,
            health: self.health,
            verdicts: self.verdicts,
            traffic: self.traffic,
            last_late_events: self.last_late_events,
            direct_flows: self.direct_flows,
            pending_handshakes: self.pending_handshakes,
            network_generation: self.network_generation,
            pinned_strategies: self.pinned_strategies,
            retained_strategies: self.retained_strategies,
            segmented_client_hellos: self.segmented_client_hellos,
            pending_delivery: self.pending_delivery,
            held_bytes: self.held_bytes,
            held_count: self.held_count,
            held_deadlines: self.held_deadlines,
            quic_flows: self.quic_flows,
            last_quic_full_prune: self.last_quic_full_prune,
            udp_silence: self.udp_silence,
            udp_silence_flows: self.udp_silence_flows,
            last_udp_silence_prune: self.last_udp_silence_prune,
            goodput_flows: self.goodput_flows,
            last_goodput_prune: self.last_goodput_prune,
            last_handshake_reap: self.last_handshake_reap,
            last_maintenance_prune: self.last_maintenance_prune,
            #[cfg(debug_assertions)]
            test_transform_panic: self.test_transform_panic,
            paused: self.paused,
            shutdown: self.shutdown,
        }
    }

    /// Заменяет runtime-настройки pipeline, сохраняя flow state и pins.
    ///
    /// Ёмкость и TTL таблицы потоков фиксируются при старте: она уже
    /// выделена, поэтому входящие значения этих двух полей игнорируются, а
    /// не создают расхождение между config и live FlowTable. По той же причине
    /// `handshake_outcome_timeout` после восстановления старого TTL повторно
    /// ограничивается им: сокращённая граница не может оказаться выше живого
    /// flow_ttl из-за большего значения во входящем конфиге.
    ///
    /// Стратегия, удалённая из нового набора, остаётся в registry только пока
    /// на неё ссылается хотя бы один активный pin. Это сохраняет разрешение
    /// стратегии для pinned-flow (точный профиль всё равно берётся из
    /// pin snapshot); после освобождения pin следующий swap её уже не
    /// удерживает. Новые потоки используют только новый набор.
    pub fn replace_config(&mut self, config: PipelineConfig) {
        let startup_flow_capacity = self.config.flow_capacity;
        let startup_flow_ttl = self.config.flow_ttl;
        // B1: смена конфига не должна потерять уже вынутые из драйвера пакеты.
        let held: Vec<FlowKey> = self
            .segmented_client_hellos
            .iter()
            .filter(|(_, state)| state.held.is_some())
            .map(|(flow, _)| *flow)
            .collect();
        let now = self.clock_now();
        for flow in held {
            let origin =
                now.and_then(|now| self.flows.lookup(&flow, now).and_then(FlowEntry::origin));
            self.flush_held_flow(&flow);
            if let Some(now) = now {
                self.mark_direct(flow, origin, now);
            }
        }
        let mut config = config.sanitized();
        config.flow_capacity = startup_flow_capacity;
        config.flow_ttl = startup_flow_ttl;
        // sanitized clamped the bound against the *incoming* flow_ttl, which a
        // hot reload may have raised. The live table keeps the startup TTL, so
        // re-clamp after the restore: the shortened outcome bound may only
        // tighten the live pin lifetime, never extend it.
        config.handshake_outcome_timeout = config
            .handshake_outcome_timeout
            .map(|timeout| timeout.max(MIN_FLOW_TTL).min(startup_flow_ttl));
        let mut retained = HashSet::new();
        for old in self.config.strategies.iter() {
            let removed = !config.strategies.iter().any(|new| new.id == old.id);
            let pinned = self
                .pinned_strategies
                .values()
                .any(|strategy| strategy.id == old.id);
            if removed && pinned {
                // Sharing the profile keeps the pin snapshot alive without a
                // deep copy; the registry entry is dropped with the last pin.
                config.strategies.push(Arc::clone(old));
                retained.insert(old.id.clone());
            }
        }
        self.udp_silence = config.udp_silence.map(UdpSilenceConfig::sanitized);
        if self.udp_silence.is_none() {
            self.udp_silence_flows.clear();
        }
        self.config = config;
        self.retained_strategies = retained;
    }

    /// Включает maintenance direct mode.
    ///
    /// Удержанные пакеты сначала попадают в FIFO: смена режима не может
    /// потерять уже вынутый из драйвера трафик.
    pub fn pause(&mut self) {
        let held: Vec<FlowKey> = self
            .segmented_client_hellos
            .iter()
            .filter(|(_, state)| state.held.is_some())
            .map(|(flow, _)| *flow)
            .collect();
        let now = self.clock_now();
        for flow in held {
            let origin =
                now.and_then(|now| self.flows.lookup(&flow, now).and_then(FlowEntry::origin));
            self.flush_held_flow(&flow);
            if let Some(now) = now {
                self.mark_direct(flow, origin, now);
            }
        }
        self.paused = true;
    }

    /// Выключает maintenance direct mode.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Останавливает чтение источника.
    pub fn shutdown(&mut self) {
        self.shutdown = true;
        self.release_all_pins();
        // Staged bytes are measured work: flush them instead of dropping
        // them without a reason on the way out.
        self.traffic.flush();
        if let Some(now) = self.clock_now() {
            let _ = catch_unwind(AssertUnwindSafe(|| self.health.prune(now)));
        }
    }

    /// Бросает FIFO доставки и учитывает её в `pipeline.delivery.dropped`.
    ///
    /// Вызывается только когда handle уже закрыт и дальнейшая доставка
    /// невозможна: оставленный в голове очереди пакет заставлял бы цикл
    /// вечно переотправлять его. Счётчик включает все виды элементов очереди:
    /// `Original` после fail-open флаша и `Rewritten` выходы стратегии.
    /// Исходный захваченный пакет адаптер переинжектирует при закрытии,
    /// поэтому это не счётчик потерянных захватов.
    ///
    /// `pipeline.sink_errors` считает неудачные попытки доставки, а этот
    /// счётчик — очередь, брошенную при закрытии; складывать их как потери
    /// пакетов нельзя.
    ///
    /// Возвращает число брошенных элементов очереди.
    pub fn abandon_pending_delivery(&mut self) -> usize {
        let dropped = self.pending_delivery.len();
        if dropped == 0 {
            return 0;
        }
        self.pending_delivery.clear();
        self.increment_id(
            CounterId::DeliveryDropped,
            u64::try_from(dropped).unwrap_or(u64::MAX),
        );
        dropped
    }

    /// Возвращает sink для проверки отправленных пакетов.
    #[must_use]
    pub const fn sink(&self) -> &Sink {
        &self.sink
    }

    /// Возвращает controller для диагностики.
    #[must_use]
    pub const fn controller(&self) -> &Policy {
        &self.controller
    }

    /// Возвращает пассивный ledger для тестов и диагностики.
    #[must_use]
    pub const fn health(&self) -> &HealthLedger {
        &self.health
    }

    /// Возвращает traffic-ledger для тестов и диагностики.
    #[must_use]
    pub const fn traffic(&self) -> &TrafficLedger {
        &self.traffic
    }

    /// Test-only mutable access to the traffic ledger.
    ///
    /// Debug builds only: production has no way to mutate observability
    /// counters from outside the packet path.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn traffic_mut(&mut self) -> &mut TrafficLedger {
        &mut self.traffic
    }

    /// Debug builds only: returns active UDP silence tracking entries for tests.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[must_use]
    pub fn udp_silence_flow_count(&self) -> usize {
        self.udp_silence_flows.len()
    }

    /// Возвращает controller для обновления кандидатов и диагностики.
    #[must_use]
    pub fn controller_mut(&mut self) -> &mut Policy {
        &mut self.controller
    }

    /// Удаляет pins handshake-потоков, истёкшие по flow TTL.
    ///
    /// Для наблюдаемых TLS-handshake истечение pin — это bounded evidence
    /// Timeout: исход записывается ровно один раз, а flow становится direct.
    /// HTTP pins освобождаются молча, как и раньше. Явный вызов, shutdown и
    /// полный sweep при исчерпании handshake capacity снимают HTTP pin по TTL;
    /// периодический фоновый проход оставляет его для reset_reused_flow и
    /// pipeline.flow_reuse.
    pub fn prune_pending_handshakes(&mut self) {
        let Some(now) = self.clock_now() else {
            return;
        };
        self.prune_at(now, false);
    }

    /// Runs the periodic maintenance pass only when its cadence has elapsed.
    ///
    /// The production packet loop calls this before blocking in recv, so a
    /// busy loop scans pending handshakes and abandoned reassemblies at most
    /// once per cadence instead of on every packet. Returns true when the pass
    /// ran. A clock panic leaves the schedule untouched and returns false: the
    /// packet itself stays direct and no timeout is invented.
    ///
    /// The pass has its own cadence instant, separate from the per-packet reap
    /// gate in `Self::maybe_reap_handshakes`. Sharing that gate would starve
    /// this pass whenever packets arrive at or above the cadence: every such
    /// packet refreshes the per-packet instant, so the periodic call that
    /// follows it in the loop would never be due.
    ///
    /// The pass is TLS-pinned: it abandons expired ClientHello reassemblies and
    /// times out observed TLS handshakes, but leaves stale HTTP pins alone so
    /// reset_reused_flow can still report pipeline.flow_reuse. A full pin sweep
    /// stays reserved for prune_pending_handshakes and shutdown. While the
    /// packet thread is blocked in recv, the pass applies on the next loop
    /// iteration (or at shutdown), not retroactively on the returning packet.
    pub fn prune_pending_handshakes_if_due(&mut self, cadence: Duration) -> bool {
        let Some(now) = self.clock_now() else {
            return false;
        };
        if self
            .last_maintenance_prune
            .is_some_and(|last| now.saturating_sub(last) < cadence)
        {
            return false;
        }
        self.prune_at(now, true);
        true
    }

    /// Applies one prune pass at an already sampled clock instant.
    ///
    /// The caller samples the clock once so the TTL comparison and the
    /// recorded reap instants cannot disagree after a slow scan. Both cadence
    /// gates advance here: a maintenance pass already did the per-packet work
    /// for this instant, so the packet path must not scan again immediately.
    /// `observed_only` keeps stale HTTP pins for reset_reused_flow in periodic
    /// passes; explicit prune and shutdown sweep every pin.
    fn prune_at(&mut self, now: Duration, observed_only: bool) {
        self.last_handshake_reap = Some(now);
        self.last_maintenance_prune = Some(now);
        self.flush_expired_held(now);
        self.prune_segmented_client_hellos(now);
        self.reap_expired_handshakes(now, observed_only);
        self.last_quic_full_prune = Some(now);
        self.quic_flows
            .retain(|_, flow| now.saturating_sub(flow.last_seen) < QUIC_FLOW_TTL);
        self.udp_silence_flows
            .retain(|_, state| now.saturating_sub(state.last_seen) < QUIC_FLOW_TTL);
        self.last_udp_silence_prune = Some(now);
        self.goodput_flows
            .retain(|_, entry| now.saturating_sub(entry.last_seen) < self.config.flow_ttl);
        self.last_goodput_prune = Some(now);
        self.direct_flows.retain(|_, sticky| sticky.until > now);
        let _ = catch_unwind(AssertUnwindSafe(|| self.health.prune(now)));
        let _ = catch_unwind(AssertUnwindSafe(|| self.verdicts.prune(now)));
        let _ = catch_unwind(AssertUnwindSafe(|| self.traffic.prune(now)));
        // One-way presentation snapshot for the control plane. No decision
        // reads it, and a panicking observability hook must never abort the
        // maintenance pass that flushes the ledger.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller.publish_traffic(&self.traffic);
        }));
        // Поздние события публикуются разностью: prune не сбрасывает счётчик,
        // а метрика должна получить ровно приращение с прошлого прохода.
        let late = self.verdicts.late_events();
        let delta = late.saturating_sub(self.last_late_events);
        self.last_late_events = late;
        if delta > 0 {
            self.increment("detect.late_event", delta);
        }
    }

    /// Проводит timeout-проверку не чаще `min(flow_ttl, 1 s)`.
    ///
    /// Проверка выполняется на пакете, но ограничена по частоте, чтобы скан
    /// pending-карты не шёл на каждом пакете. Gate `last_handshake_reap`
    /// относится только к этой проверке: периодический проход
    /// [`Self::prune_pending_handshakes_if_due`] ведёт собственный instant и
    /// применяется, даже если каждый пакет освежает пер-packet gate. Пока recv
    /// заблокирован, прохода нет: истёкший timeout применится на следующей
    /// итерации цикла после возврата первого пакета или при shutdown, который
    /// освобождает все pins.
    fn maybe_reap_handshakes(&mut self, now: Duration) {
        let interval = self.config.flow_ttl.min(HANDSHAKE_REAP_INTERVAL);
        if self
            .last_handshake_reap
            .is_some_and(|last| now.saturating_sub(last) < interval)
        {
            return;
        }
        self.last_handshake_reap = Some(now);
        self.reap_expired_handshakes(now, true);
    }

    /// Возвращает порог ожидания наблюдаемого TLS-handshake.
    ///
    /// Opt-in `handshake_outcome_timeout` сокращает его для passive failover:
    /// black-hole handshake получает Timeout раньше `flow_ttl` и открывает
    /// breaker на практическом масштабе времени. HTTP pins и pin release
    /// остаются на `flow_ttl`; capacity sweep проходит через тот же reap и
    /// применяет сокращённый порог только к наблюдаемым pin'ам. Значение
    /// уже ограничено `flow_ttl` в sanitized, поэтому здесь достаточно
    /// fallback на flow_ttl.
    fn observed_handshake_ttl(&self) -> Duration {
        // Сокращённый порог принадлежит пассивному пути. Администратор может
        // включить auto_switch во время работы, не пересобирая конфиг
        // pipeline, поэтому режим проверяется у controller'а на каждом чтении.
        // Контроллер — чужой код на горячем пути: паника не должна
        // разворачивать packet thread. Fail-safe выбор — длинный flow_ttl,
        // чтобы сбой не превращал медленные реальные handshake в отказы.
        let passive = catch_unwind(AssertUnwindSafe(|| {
            self.controller.passive_timeout_active()
        }))
        .unwrap_or(false);
        if !passive {
            return self.config.flow_ttl;
        }
        self.config
            .handshake_outcome_timeout
            .unwrap_or(self.config.flow_ttl)
    }

    /// Завершает истёкшие pins; наблюдаемые handshake получают Timeout.
    ///
    /// Фоновый проход ограничен наблюдаемыми TLS-pin'ами: HTTP pin
    /// освобождается явным prune, полным sweep при исчерпании handshake
    /// capacity или новым SYN. Иначе фоновая проверка забирала бы stale
    /// HTTP-pin раньше reset_reused_flow и теряла бы `pipeline.flow_reuse`.
    ///
    /// Порог для наблюдаемого TLS-pin — эффективный observation timeout, для
    /// остальных записей — `flow_ttl`. Сокращается только пассивный путь:
    /// без opt-in оба значения совпадают.
    fn reap_expired_handshakes(&mut self, now: Duration, observed_only: bool) {
        let ttl = self.config.flow_ttl;
        let observed_ttl = self.observed_handshake_ttl();
        let expired: Vec<FlowKey> = self
            .pending_handshakes
            .iter()
            .filter(|(_, pending)| {
                let effective = if pending.observes { observed_ttl } else { ttl };
                (!observed_only || pending.observes) && pending.is_stale(now, effective)
            })
            .map(|(flow, _)| *flow)
            .collect();
        for flow in expired {
            let Some(pending) = self.pending_handshakes.remove(&flow) else {
                continue;
            };
            if pending.observes {
                self.finish_pending_handshake(flow, pending, HandshakeOutcome::Timeout, now);
            } else {
                self.complete_flow(&flow);
            }
        }
    }

    /// Публикует исход и снимает pin.
    ///
    /// Вызывающий уже удалил запись из карты: это даёт exactly-once семантику
    /// даже при повторном inbound-пакете или повторном prune.
    fn finish_pending_handshake(
        &mut self,
        flow: FlowKey,
        pending: PendingHandshake,
        outcome: HandshakeOutcome,
        now: Duration,
    ) {
        // Запоздалый исход не должен даже снять новый pin того же FlowKey.
        if pending.network_generation != self.network_generation {
            return;
        }
        let latency = now.saturating_sub(pending.first_seen);
        if outcome.is_success() {
            self.increment(HANDSHAKE_SUCCESS_METRIC, 1);
        } else {
            self.increment(HANDSHAKE_FAILURE_METRIC, 1);
        }
        self.observe(HANDSHAKE_LATENCY_METRIC, latency);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller.record_outcome_for_key_with_probe(
                &flow,
                &pending.key,
                &pending.strategy,
                outcome,
                latency,
                now,
                pending.probe_ownership,
            );
        }));
        match outcome {
            HandshakeOutcome::Timeout => {
                self.observe_health(
                    TcpObservation::Timeout {
                        flow,
                        key: pending.key.clone(),
                    },
                    now,
                );
                if matches!(flow.dst_ip, IpAddr::V4(_)) {
                    let verdict = self.verdicts.on_timeout(flow, now);
                    self.count_verdict(&flow, verdict, now);
                }
            }
            HandshakeOutcome::Retransmit => {
                self.observe_health(
                    TcpObservation::Retransmit {
                        flow,
                        key: pending.key.clone(),
                    },
                    now,
                );
                if matches!(flow.dst_ip, IpAddr::V4(_)) {
                    let verdict = self.verdicts.on_retransmit(flow, now);
                    self.count_verdict(&flow, verdict, now);
                }
            }
            HandshakeOutcome::Success | HandshakeOutcome::Reset => {}
        }
        if outcome.is_failure() {
            // Повторная ретрансмиссия после зафиксированного отказа не должна
            // снова классифицироваться и мутировать уже сломанный handshake.
            let origin = self.flows.lookup(&flow, now).and_then(FlowEntry::origin);
            self.mark_direct(flow, origin, now);
        }
        self.complete_flow(&flow);
    }

    /// Применяет входящее свидетельство к ожидающему TLS-handshake.
    ///
    /// Корреляция — точный обратный FlowKey плюс pin TTL. Неизвестный
    /// входящий пакет ничего не создаёт и остаётся direct.
    fn record_inbound_evidence(&mut self, flow: FlowKey, evidence: InboundEvidence, now: Duration) {
        self.record_pending_outcome(flow, evidence.outcome(), now);
    }

    /// Публикует исход только для наблюдаемого pinned-handshake.
    ///
    /// Запись удаляется до публикации: повторный inbound-пакет или повторный
    /// retransmit уже не найдут pin и не создадут второй исход. TTL проверяется
    /// здесь, в момент корреляции, а не только фоновым sweep: поздний
    /// ServerHello/RST не должен стать Success/Reset из-за того, что очередной
    /// проход ещё не успел снять pin.
    fn record_pending_outcome(&mut self, flow: FlowKey, outcome: HandshakeOutcome, now: Duration) {
        if !self
            .pending_handshakes
            .get(&flow)
            .is_some_and(|pending| pending.observes)
        {
            return;
        }
        let Some(pending) = self.pending_handshakes.remove(&flow) else {
            return;
        };
        let outcome = if pending.is_stale(now, self.observed_handshake_ttl()) {
            HandshakeOutcome::Timeout
        } else {
            outcome
        };
        self.finish_pending_handshake(flow, pending, outcome, now);
    }

    fn complete_flow(&mut self, flow: &FlowKey) {
        if let Some(strategy) = self.pinned_strategies.remove(flow) {
            self.release_retained_strategy(&strategy.id);
        }
        // B1: переход состояния сначала выталкивает удержанные пакеты в FIFO.
        self.flush_held_flow(flow);
        self.take_segmented(flow);
        self.goodput_flows.remove(flow);
        let _ = catch_unwind(AssertUnwindSafe(|| self.controller.complete_flow(flow)));
    }

    /// Drops a pin-only strategy from the registry after its last pin is gone.
    fn release_retained_strategy(&mut self, id: &StrategyId) {
        if !self.retained_strategies.contains(id) {
            return;
        }
        if self
            .pinned_strategies
            .values()
            .any(|strategy| strategy.id == *id)
        {
            return;
        }
        self.config.strategies.retain(|strategy| strategy.id != *id);
        self.retained_strategies.remove(id);
    }

    /// Завершает abandoned reassembly без packet-level fail-open счётчиков.
    ///
    /// Удаление записи до increment даёт exactly-once семантику при повторных
    /// prune/shutdown/reuse вызовах. Удержанный полёт сначала уходит в FIFO:
    /// отказ от пересборки не теряет захваченные пакеты.
    fn abandon_segmented_client_hello(&mut self, flow: &FlowKey) {
        let Some(state) = self.take_segmented(flow) else {
            return;
        };
        if let Some(held) = state.held {
            self.enqueue_held(held, false, None);
        }
        self.increment_id(CounterId::ReassemblyAbandoned, 1);
    }

    /// Убирает состояние потока, вычитая его удержанный payload из бюджета.
    fn take_segmented(&mut self, flow: &FlowKey) -> Option<SegmentedClientHello> {
        let state = self.segmented_client_hellos.remove(flow)?;
        self.held_bytes = self.held_bytes.saturating_sub(state.held_payload_len());
        if state.held.is_some() {
            self.held_count = self.held_count.saturating_sub(1);
        }
        Some(state)
    }

    /// Выталкивает удержанные пакеты потока в FIFO в порядке захвата.
    ///
    /// Возвращает true, если что-то было удержано. Состояние удаляется: после
    /// флаша поток больше не удерживается (B13).
    fn flush_held_flow(&mut self, flow: &FlowKey) -> bool {
        let Some(state) = self.take_segmented(flow) else {
            return false;
        };
        let Some(held) = state.held else {
            return false;
        };
        if !held.payload.is_empty() {
            // Вытолкнутый в FIFO payload уже уйдёт на провод, поэтому RST
            // после него — не отказ в connect.
            self.flows.mark_payload_seen(flow);
        }
        self.enqueue_held(held, false, None);
        true
    }

    /// Флашит удержание как fail-open.
    ///
    /// Пакеты уходят неизменными, `flushed` растёт, а исход доставки
    /// учитывается только после фактической выдачи последнего пакета.
    fn flush_held_flow_fail_open(&mut self, flow: &FlowKey, reason: &'static str) -> bool {
        let Some(state) = self.take_segmented(flow) else {
            return false;
        };
        let Some(held) = state.held else {
            return false;
        };
        if !held.payload.is_empty() {
            self.flows.mark_payload_seen(flow);
        }
        self.enqueue_held(held, true, Some(reason));
        true
    }

    /// Переводит удержанный полёт в FIFO по одному пакету.
    fn enqueue_held(
        &mut self,
        held: HeldClientHello,
        flushed: bool,
        fail_open: Option<&'static str>,
    ) {
        let last = held.segments.len().saturating_sub(1);
        for (index, segment) in held.segments.into_iter().enumerate() {
            self.pending_delivery.push_back(PendingDelivery::Original {
                packet: segment.packet,
                flushed,
                fail_open: if index == last { fail_open } else { None },
            });
        }
    }

    /// Возвращает true, если хотя бы один поток удерживает первый полёт.
    fn has_held_flows(&self) -> bool {
        self.held_count > 0
    }

    /// Учитывает добавленные в удержание байты и сразу применяет глобальный
    /// предел. Возвращает false, если вытеснен текущий поток: его пакеты уже
    /// в FIFO, и классификацию продолжать нельзя.
    fn account_held_bytes(&mut self, flow: &FlowKey, added: usize, now: Duration) -> bool {
        if added == 0 {
            return true;
        }
        self.held_bytes = self.held_bytes.saturating_add(added);
        self.increment_id(CounterId::ReassemblyHeld, 1);
        self.evict_held_over_cap(flow, now)
    }

    /// Возвращает true, если поток сейчас удерживает первый полёт.
    fn flow_is_holding(&self, flow: &FlowKey) -> bool {
        self.segmented_client_hellos
            .get(flow)
            .is_some_and(|state| state.held.is_some())
    }

    /// Возвращает дедлайн удержания потока, если он удерживается.
    fn held_deadline(&self, flow: &FlowKey) -> Option<Duration> {
        self.segmented_client_hellos
            .get(flow)
            .and_then(|state| state.held.as_ref())
            .map(|held| held.started.saturating_add(HELD_CLIENT_HELLO_TIMEOUT))
    }

    /// Регистрирует начало удержания в счётчике и индексе дедлайнов.
    fn track_hold(&mut self, flow: FlowKey, started: Duration) {
        self.held_count += 1;
        self.note_hold_deadline(flow, started.saturating_add(HELD_CLIENT_HELLO_TIMEOUT));
    }

    /// Добавляет дедлайн удержания. Дедлайн считается от `started` и не
    /// продлевается на месте; повторное удержание того же потока кладёт новую
    /// запись, а старая остаётся в куче устаревшей и отбрасывается при чтении.
    fn note_hold_deadline(&mut self, flow: FlowKey, deadline: Duration) {
        self.held_deadlines.push(Reverse((deadline, flow)));
    }

    /// Возвращает самый старый активный hold: сначала дедлайн, затем ключ.
    ///
    /// При фиксированном таймауте этот порядок совпадает с порядком времени
    /// первого удержания. Устаревшие записи сверху кучи отбрасываются; живая
    /// вершина остаётся в куче, чтобы повторный вызов вернул тот же поток.
    fn oldest_held(&mut self) -> Option<FlowKey> {
        loop {
            let top = self.held_deadlines.peek().map(|Reverse(entry)| *entry);
            let (deadline, flow) = top?;
            if self.held_deadline(&flow) == Some(deadline) {
                return Some(flow);
            }
            self.held_deadlines.pop();
        }
    }

    /// Флашит потоки, у которых истёк 60-мс дедлайн удержания.
    ///
    /// Вызывается периодическим maintenance, поэтому удержание не зависит от
    /// прихода следующего пакета. После флаша поток становится Direct (B13).
    /// Потоки выходят в порядке дедлайнов; записи снятых или изменённых
    /// удержаний игнорируются.
    fn flush_expired_held(&mut self, now: Duration) {
        loop {
            let top = self.held_deadlines.peek().map(|Reverse(entry)| *entry);
            let Some((deadline, flow)) = top else {
                return;
            };
            if deadline > now {
                return;
            }
            self.held_deadlines.pop();
            if self.held_deadline(&flow) != Some(deadline) {
                continue;
            }
            let origin = self.flows.lookup(&flow, now).and_then(FlowEntry::origin);
            self.flush_held_flow(&flow);
            self.mark_direct(flow, origin, now);
        }
    }

    /// Возвращает объём payload, удержанного потоком.
    fn held_payload_len(&self, flow: &FlowKey) -> usize {
        self.segmented_client_hellos
            .get(flow)
            .map_or(0, SegmentedClientHello::held_payload_len)
    }

    /// Добавляет сегмент в удержание потока.
    fn observe_held_segment(
        &mut self,
        flow: &FlowKey,
        packet: &PacketRecord,
        seq: u32,
        payload: &[u8],
        flags: u8,
        now: Duration,
    ) -> SegmentedObserve {
        let Some(state) = self.segmented_client_hellos.get_mut(flow) else {
            return SegmentedObserve::Tracked;
        };
        state.observe(Some(packet), seq, payload, flags, now)
    }

    /// Начинает удержание первого неполного ClientHello.
    ///
    /// Классификация не выполняется: сохраняются только сырые пакеты и
    /// framing-границы. Предел на поток и глобальный бюджет проверяются здесь
    /// же, поэтому удержание не может вырасти неограниченно.
    /// Возвращает true, когда удержание действительно начато. Слишком большой
    /// первый сегмент не сохраняется и уходит обычным fail-open путём.
    fn begin_hold(
        &mut self,
        flow: &FlowKey,
        packet: &PacketRecord,
        payload: &[u8],
        flags: u8,
        now: Duration,
    ) -> bool {
        if self.config.flow_capacity == 0 || payload.len() > MAX_HANDSHAKE_BYTES {
            return false;
        }
        let Some(entry) = self.flows.lookup(flow, now) else {
            return false;
        };
        let Some(origin) = entry.origin() else {
            return false;
        };
        let flow_first_seen = entry.first_seen();
        if self.segmented_client_hellos.len() >= self.config.flow_capacity {
            self.prune_segmented_client_hellos(now);
            if self.segmented_client_hellos.len() >= self.config.flow_capacity {
                return false;
            }
        }

        let mut state = SegmentedClientHello::new(origin, flow_first_seen, now);
        let _ = state.observe(None, origin, payload, flags, now);
        state.start_hold(packet, payload, flags, now);
        self.held_bytes = self.held_bytes.saturating_add(payload.len());
        self.segmented_client_hellos.insert(*flow, state);
        self.track_hold(*flow, now);
        self.increment_id(CounterId::ReassemblyHeld, 1);
        let _ = self.evict_held_over_cap(flow, now);
        true
    }

    /// Возвращает удержанные сегменты в порядке захвата.
    fn held_segments(&self, flow: &FlowKey) -> Vec<(u32, Vec<u8>)> {
        self.segmented_client_hellos
            .get(flow)
            .and_then(|state| state.held.as_ref())
            .map(|held| {
                held.segments
                    .iter()
                    .filter_map(|segment| {
                        held.payload
                            .get(segment.offset..segment.offset.saturating_add(segment.len))
                            .map(|payload| (segment.seq, payload.to_vec()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Вытесняет самый старый удерживаемый поток при глобальном пределе.
    ///
    /// Порядок детерминирован: сначала по времени первого удержания, затем по
    /// ключу потока. Возвращает false, если вытеснен текущий поток: его пакеты
    /// уже в FIFO, и вызывающий не должен продолжать классификацию.
    fn evict_held_over_cap(&mut self, current: &FlowKey, now: Duration) -> bool {
        while self.held_bytes > MAX_HELD_BYTES {
            let oldest = self.oldest_held();
            let Some(flow) = oldest else {
                self.held_bytes = 0;
                break;
            };
            let origin = self.flows.lookup(&flow, now).and_then(FlowEntry::origin);
            self.flush_held_flow(&flow);
            self.mark_direct(flow, origin, now);
            if flow == *current {
                return false;
            }
        }
        true
    }

    /// Флашит поток, который не удалось удержать или выпустить.
    ///
    /// Удержанные пакеты уходят в FIFO в порядке захвата, поток становится
    /// Direct до конца рукопожатия (B13). Возвращает true, если что-то
    /// флашнулось и текущий пакет уже в очереди.
    fn flush_held_direct(&mut self, flow: &FlowKey) -> bool {
        if !self.flow_is_holding(flow) {
            return false;
        }
        let now = self.clock_now();
        let origin = now.and_then(|now| self.flows.lookup(flow, now).and_then(FlowEntry::origin));
        self.flush_held_flow(flow);
        if let Some(now) = now {
            self.mark_direct(*flow, origin, now);
        }
        true
    }

    /// Обрабатывает SYN/FLUSH-событие во время удержания.
    ///
    /// Сначала удержанные пакеты попадают в FIFO, затем текущий пакет: порядок
    /// захвата сохраняется. Для нового SYN состояние пятикортежа сбрасывается,
    /// чтобы следующее соединение снова могло классифицироваться.
    fn interrupt_hold(
        &mut self,
        flow: &FlowKey,
        packet: &PacketRecord,
        seq: u32,
        flags: u8,
        mss: Option<u16>,
        now: Duration,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.flush_held_flow(flow);
        let origin = self.flows.lookup(flow, now).and_then(FlowEntry::origin);
        if flags & TCP_FLAG_SYN != 0 {
            self.reset_reused_flow(flow, seq.wrapping_add(1), now);
            if let Some(entry) = self.flows.get_or_create(*flow, now) {
                entry.observe_syn(seq);
                entry.observe_client_mss(mss);
            }
        } else {
            self.mark_direct(*flow, origin, now);
        }
        self.pending_delivery.push_back(PendingDelivery::Original {
            packet: packet.clone(),
            flushed: false,
            fail_open: None,
        });
        Ok(PipelineStep::Held)
    }

    /// Флашит поток с нарушенной непрерывностью и уходит Direct.
    fn held_invalid(
        &mut self,
        flow: &FlowKey,
        packet: &PacketRecord,
        now: Duration,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        let origin = self.flows.lookup(flow, now).and_then(FlowEntry::origin);
        self.flush_held_flow_fail_open(flow, REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED);
        self.pending_delivery.push_back(PendingDelivery::Original {
            packet: packet.clone(),
            flushed: false,
            fail_open: None,
        });
        self.mark_direct(*flow, origin, now);
        self.count_fail_open_attempt(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED);
        Ok(PipelineStep::Held)
    }

    /// Ставит куски выпущенного ClientHello в FIFO по одному.
    ///
    /// Подделки fake-профиля прикрепляются к первому куску и уходят перед ним:
    /// порядок совпадает с обычным `inject` (fake, затем outputs), а
    /// per-packet FIFO сохраняет учёт выпущенных сегментов.
    fn enqueue_release(&mut self, flow: FlowKey, plan: TransformPlan) -> PipelineStep {
        let original = plan.original.clone();
        let mut fakes = plan.fake_packets;
        for (index, output) in plan.outputs.into_iter().enumerate() {
            self.pending_delivery.push_back(PendingDelivery::Rewritten {
                flow,
                output,
                original: original.clone(),
                index,
                fakes: if index == 0 {
                    std::mem::take(&mut fakes)
                } else {
                    Vec::new()
                },
            });
        }
        PipelineStep::Held
    }

    /// Строит план выпуска удержанного ClientHello по профилю стратегии.
    ///
    /// Split-границы применяются только внутри первой TLS-записи: байты после
    /// неё — неизменяемый хвост. Реальные куски собираются по захваченным
    /// сегментам, поэтому flags/options/PSH каждого куска совпадают с
    /// контрактом. Fake-профиль получает синтетический пакет только ради
    /// подделок: его outputs отбрасываются, потому что были бы собраны из
    /// заголовков первого сегмента. Стратегия применяется напрямую, без
    /// повторного прохода pipeline. Возвращает план и длину неизменного хвоста
    /// (0 без хвоста); счётчик хвоста растёт только после принятия плана.
    fn apply_context(&self, flow: &FlowKey, rule_key: &RuleKey) -> ApplyContext {
        let IpAddr::V4(dst_ip) = flow.dst_ip else {
            return ApplyContext::default();
        };
        ApplyContext {
            server_hops: self.health.server_hops_for(flow, rule_key, dst_ip),
            injector_hops: self.health.injector_hops_for(flow, rule_key, dst_ip),
        }
    }

    #[cfg(test)]
    fn held_release_plan(
        &self,
        flow: &FlowKey,
        strategy: &Strategy,
        mss: usize,
    ) -> Option<(TransformPlan, usize)> {
        self.held_release_plan_with_context(flow, strategy, mss, ApplyContext::default())
    }

    fn held_release_plan_with_context(
        &self,
        flow: &FlowKey,
        strategy: &Strategy,
        mss: usize,
        ctx: ApplyContext,
    ) -> Option<(TransformPlan, usize)> {
        let state = self.segmented_client_hellos.get(flow)?;
        if !state.held_ready() {
            return None;
        }
        let held = state.held.as_ref()?;
        let expected = state.expected_len?;
        let first = held.payload.get(..expected)?;
        let (boundaries, disorder, seqovl, fakes) = match &strategy.profile {
            StrategyProfile::TcpSplit(profile) => (vec![profile.split_at()], false, 0, Vec::new()),
            StrategyProfile::TlsRecordSplit(profile) => {
                if profile.seqovl_pattern() != adpi_strategies::SeqOvlPattern::Real {
                    let (plan, tail_bytes) =
                        held_synthetic_plan(strategy, held, state.origin, expected, mss, ctx)?;
                    let plan = match strategy.window_size {
                        Some(window) => wssize::clamp_plan(plan, window),
                        None => plan,
                    };
                    return Some((plan, tail_bytes));
                }
                (
                    profile.boundaries(first)?,
                    profile.disorder(),
                    profile.seqovl(),
                    Vec::new(),
                )
            }
            StrategyProfile::FakeTls(profile) => {
                let fakes = held_fake_packets(strategy, held, state.origin, expected, ctx)?;
                let split = profile.real_split_profile();
                let (boundaries, disorder, seqovl) = held_split_parameters(split.as_ref(), first);
                (boundaries, disorder, seqovl, fakes)
            }
            StrategyProfile::Composite(profile) => {
                if profile
                    .split()
                    .is_some_and(|s| s.seqovl_pattern() != adpi_strategies::SeqOvlPattern::Real)
                {
                    let (plan, tail_bytes) =
                        held_synthetic_plan(strategy, held, state.origin, expected, mss, ctx)?;
                    let plan = match strategy.window_size {
                        Some(window) => wssize::clamp_plan(plan, window),
                        None => plan,
                    };
                    return Some((plan, tail_bytes));
                }
                let fakes = if profile.fake().is_some() {
                    held_fake_packets(strategy, held, state.origin, expected, ctx)?
                } else {
                    Vec::new()
                };
                let (boundaries, disorder, seqovl) = held_split_parameters(profile.split(), first);
                (boundaries, disorder, seqovl, fakes)
            }
            StrategyProfile::HostFakeSplit(_) => {
                let (plan, tail_bytes) =
                    held_synthetic_plan(strategy, held, state.origin, expected, mss, ctx)?;
                let plan = match strategy.window_size {
                    Some(window) => wssize::clamp_plan(plan, window),
                    None => plan,
                };
                return Some((plan, tail_bytes));
            }
            StrategyProfile::Direct
            | StrategyProfile::IpFrag(_)
            | StrategyProfile::UdpLen(_)
            | StrategyProfile::SynData(_) => {
                return None;
            }
        };
        let (plan, tail_bytes) = held_release_plan(
            state.origin,
            held,
            expected,
            HeldRelease {
                boundaries: &boundaries,
                disorder,
                seqovl,
                mss,
                fakes,
            },
        )?;
        let plan = match strategy.window_size {
            Some(window) => wssize::clamp_plan(plan, window),
            None => plan,
        };
        Some((plan, tail_bytes))
    }

    /// Считает незавершённые пересборки, у которых истёк flow TTL.
    fn prune_segmented_client_hellos(&mut self, now: Duration) {
        let expired: Vec<FlowKey> = self
            .segmented_client_hellos
            .iter()
            .filter(|(_, state)| now.saturating_sub(state.last_seen) >= self.config.flow_ttl)
            .map(|(flow, _)| *flow)
            .collect();
        for flow in expired {
            self.abandon_segmented_client_hello(&flow);
        }
    }

    /// Возвращает monotonic time, не разворачивая pipeline при панике clock.
    fn clock_now(&self) -> Option<Duration> {
        match catch_unwind(AssertUnwindSafe(|| self.clock.now())) {
            Ok(now) => Some(now),
            Err(_) => {
                self.increment(METRIC_CLOCK_ERRORS, 1);
                None
            }
        }
    }

    /// Возвращает monotonic время для замены policy controller'а.
    ///
    /// None означает панику clock: вызывающий не должен подменять время нулём,
    /// иначе dwell и TTL домена выглядели бы ложно истёкшими.
    #[must_use]
    pub fn monotonic_now(&self) -> Option<Duration> {
        self.clock_now()
    }

    /// Возвращает wall clock для аудита и проверки свежести resolver.
    ///
    /// Паника clock означает, что время неизвестно, поэтому возвращается None,
    /// а не 0: ноль — валидный epoch timestamp и «самая старая» запись, и
    /// подставлять его вместо неизвестного времени нельзя.
    fn clock_wall_ms(&self) -> Option<u64> {
        match catch_unwind(AssertUnwindSafe(|| self.clock.wall_clock_ms())) {
            Ok(now) => Some(now),
            Err(_) => {
                self.increment(METRIC_CLOCK_ERRORS, 1);
                None
            }
        }
    }

    fn release_all_pins(&mut self) {
        let flows: Vec<FlowKey> = self.pending_handshakes.keys().copied().collect();
        for flow in flows {
            self.complete_flow(&flow);
        }
        self.pending_handshakes.clear();
        self.pinned_strategies.clear();
        let retained: Vec<StrategyId> = self.retained_strategies.iter().cloned().collect();
        for id in retained {
            self.release_retained_strategy(&id);
        }

        // Незавершённый ClientHello уже ушёл direct по своим фрагментам, но
        // без явного события завершения TCP это видно только при shutdown.
        let incomplete: Vec<FlowKey> = self.segmented_client_hellos.keys().copied().collect();
        for flow in incomplete {
            self.abandon_segmented_client_hello(&flow);
        }
    }

    /// Снимает незавершённые наблюдения при смене сети или пробуждении.
    /// Старые ответы и истечение срока больше не влияют на оценки стратегий.
    pub fn cancel_pending_observations(&mut self) {
        // После ServerHello handshake уже завершён, но FIN ещё может дать Healthy.
        self.verdicts.cancel_pending_observations();
        self.health.cancel_pending_observations(self.clock_now());
        self.traffic.flush();
        let flows: Vec<_> = self
            .pending_handshakes
            .iter()
            .filter_map(|(flow, pending)| pending.observes.then_some(*flow))
            .collect();
        for flow in flows {
            self.complete_handshake(&flow);
            self.flows.remove(&flow);
        }
    }

    /// Начинает новое поколение после сгруппированного изменения интерфейсов.
    /// Номер существует только в памяти и не идентифицирует сеть между запусками.
    pub fn network_changed(&mut self) {
        self.network_generation = self.network_generation.wrapping_add(1);
        self.cancel_pending_observations();
        self.health = HealthLedger::new();
        self.verdicts = VerdictState::new();
        self.controller.network_changed();
    }

    /// Завершает handshake потока и снимает pin.
    pub fn complete_handshake(&mut self, flow: &FlowKey) {
        self.complete_flow(flow);
        self.pending_handshakes.remove(flow);
    }

    /// Передаёт успешный исход handshake адаптивной политике.
    ///
    /// Счётчик и наблюдение задержки пишутся первыми и через panic-safe
    /// helpers: паника clock или controller не должна скрывать уже
    /// случившийся исход и не должна считать его дважды.
    ///
    /// Ровно один вызов на handshake — контракт вызывающего: pipeline не
    /// дедуплицирует обратные вызовы, и каждый вызов считается отдельным
    /// исходом (счётчик успеха и одно наблюдение задержки).
    pub fn record_success(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
    ) {
        self.increment(HANDSHAKE_SUCCESS_METRIC, 1);
        self.observe(HANDSHAKE_LATENCY_METRIC, latency);
        if let Some(now) = self.clock_now() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.controller
                    .record_success(flow, domain, strategy, latency, now)
            }));
        }
        self.complete_handshake(flow);
    }

    /// Передаёт неуспешный исход handshake адаптивной политике.
    ///
    /// Счётчик и наблюдение задержки пишутся первыми и через panic-safe
    /// helpers по тем же причинам, что и в record_success.
    ///
    /// Ровно один вызов на handshake — контракт вызывающего: pipeline не
    /// дедуплицирует обратные вызовы, и каждый вызов считается отдельным
    /// исходом (счётчик отказа и одно наблюдение задержки).
    pub fn record_failure(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
    ) {
        self.increment(HANDSHAKE_FAILURE_METRIC, 1);
        self.observe(HANDSHAKE_LATENCY_METRIC, latency);
        if let Some(now) = self.clock_now() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.controller
                    .record_failure(flow, domain, strategy, latency, now)
            }));
        }
        self.complete_handshake(flow);
    }

    /// Обрабатывает следующий захваченный пакет.
    pub fn run_next(&mut self) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.run_next_with(|_| ())
    }

    /// Обрабатывает пакет, применяя внешнее состояние после recv.
    ///
    /// Callback вызывается между получением пакета и его классификацией.
    /// Composition root применяет здесь новый policy snapshot: даже если
    /// поток был заблокирован в recv, первый же захваченный пакет уже
    /// обрабатывается по новой политике. Ошибка recv callback не вызывает.
    pub fn run_next_with<F>(
        &mut self,
        mut after_recv: F,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>>
    where
        F: FnMut(&mut Self),
    {
        // B9: дедлайн удержания проверяется на каждом вызове, поэтому он не
        // зависит от cadence фонового maintenance.
        if self.has_held_flows() {
            if let Some(now) = self.clock_now() {
                self.flush_expired_held(now);
            }
        }
        // B10: сначала ровно один пакет из FIFO, источник читается только при
        // пустой очереди. Один вызов не отправляет пачку.
        if let Some(step) = self.drain_pending()? {
            return Ok(step);
        }
        if self.shutdown {
            return Ok(PipelineStep::Shutdown);
        }

        let packet = match self.source.recv() {
            Ok(Some(packet)) => packet,
            Ok(None) => {
                self.shutdown = true;
                self.release_all_pins();
                return self.drain_pending()?.map_or(Ok(PipelineStep::Shutdown), Ok);
            }
            Err(error) => {
                self.increment_id(CounterId::SourceErrors, 1);
                return Err(PipelineError::Source(error));
            }
        };
        self.increment_id(CounterId::Packets, 1);
        after_recv(self);
        self.process(packet)
    }

    /// Отдаёт не больше одного пакета из внутренней FIFO.
    ///
    /// None означает пустую очередь: вызывающий читает источник. Ошибка sink
    /// прерывает вызов, но снятый пакет возвращается в голову FIFO и будет
    /// доставлен при следующем вызове — ровно один раз.
    fn drain_pending(
        &mut self,
    ) -> Result<Option<PipelineStep>, PipelineError<Source::Error, Sink::Error>> {
        let Some(item) = self.pending_delivery.pop_front() else {
            return Ok(None);
        };
        match item {
            PendingDelivery::Original {
                packet,
                flushed,
                fail_open,
            } => {
                // Пакет снимается с очереди только после успешной доставки:
                // ошибка sink возвращает его в голову FIFO, а счётчики
                // flushed и fail-open растут лишь по факту выдачи.
                if let Err(error) = self.deliver(&packet) {
                    self.increment_id(CounterId::SinkErrors, 1);
                    if fail_open.is_some() {
                        self.count_fail_open_delivery(false);
                    }
                    self.pending_delivery.push_front(PendingDelivery::Original {
                        packet,
                        flushed,
                        fail_open: None,
                    });
                    return Err(match error {
                        DeliveryError::Failed(error) => PipelineError::Sink {
                            error,
                            delivery: SinkDelivery::None,
                        },
                        DeliveryError::Panicked => PipelineError::SinkPanic {
                            delivery: SinkDelivery::None,
                        },
                    });
                }
                self.increment_id(CounterId::Direct, 1);
                if flushed {
                    self.increment_id(CounterId::ReassemblyFlushed, 1);
                }
                if fail_open.is_some() {
                    self.count_fail_open_delivery(true);
                }
                Ok(Some(PipelineStep::Forwarded(packet)))
            }
            PendingDelivery::Rewritten {
                flow,
                output,
                original,
                index,
                fakes,
            } => {
                for fake in &fakes {
                    let address = output_address(fake);
                    if let Err(error) = self.deliver_parts(&fake.bytes, &address) {
                        self.increment_id(CounterId::SinkErrors, 1);
                        // Настоящий кусок остаётся в голове FIFO; уже
                        // отправлять его повторно нельзя, а подделки — дубли,
                        // поэтому отказ decoy не отменяет реальный сегмент.
                        self.pending_delivery
                            .push_front(PendingDelivery::Rewritten {
                                flow,
                                output,
                                original,
                                index,
                                fakes: Vec::new(),
                            });
                        return Err(match error {
                            DeliveryError::Failed(error) => PipelineError::Sink {
                                error,
                                delivery: SinkDelivery::Partial(index),
                            },
                            DeliveryError::Panicked => PipelineError::SinkPanic {
                                delivery: SinkDelivery::Partial(index),
                            },
                        });
                    }
                }
                let packet = packet_from_output(&output);
                if let Err(error) = self.deliver(&packet) {
                    self.increment_id(CounterId::SinkErrors, 1);
                    // Повторная доставка сохраняет FIFO, но локальный сбой
                    // прерывает наблюдение до возможного сетевого тайм-аута.
                    if self.pending_handshakes.contains_key(&flow) {
                        self.complete_handshake(&flow);
                    }
                    self.pending_delivery
                        .push_front(PendingDelivery::Rewritten {
                            flow,
                            output,
                            original,
                            index,
                            fakes: Vec::new(),
                        });
                    return Err(match error {
                        DeliveryError::Failed(error) => PipelineError::Sink {
                            error,
                            delivery: SinkDelivery::Partial(index),
                        },
                        DeliveryError::Panicked => PipelineError::SinkPanic {
                            delivery: SinkDelivery::Partial(index),
                        },
                    });
                }
                self.increment_id(CounterId::ReassemblyReleased, 1);
                if index == 0 {
                    self.increment_id(CounterId::Injected, 1);
                }
                Ok(Some(PipelineStep::Injected(TransformPlan {
                    original,
                    outputs: vec![output],
                    fake_packets: Vec::new(),
                    seq_delta: 0,
                })))
            }
        }
    }

    fn process(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        let Some(started) = self.clock_now() else {
            // Время неизвестно: классификация и бюджет недостоверны, пакет
            // уходит direct. Паника clock не должна разворачивать run_next.
            return self.forward(packet);
        };
        let view = match PacketView::parse(&packet.bytes, &packet.addr) {
            Ok(view) => view,
            Err(_) => {
                self.increment_id(CounterId::ParseErrors, 1);
                return self.forward(packet);
            }
        };

        if self.paused || packet.addr.impostor || packet.addr.loopback {
            return self.forward(packet);
        }

        // UDP/QUIC branch. It runs before the TCP-only guard and never
        // rewrites the captured datagram in place: fakes are separate impostor
        // packets and the original is delivered exactly once after them, unless
        // `fragment_bytes` replaces it with two IPv4 fragments.
        if let Some(datagram) = view.udp() {
            if view.is_ipv6() {
                return self.forward(packet);
            }
            if packet.addr.direction == PacketDirection::Outbound {
                let flow_key = view.flow_key();
                let proto_class = classify_udp_payload(datagram.header.dst_port, datagram.payload);
                match proto_class {
                    UdpProtoClass::Stun => {
                        self.increment(METRIC_UDP_CLASS_STUN, 1);
                    }
                    UdpProtoClass::DiscordIpDiscovery => {
                        self.increment(METRIC_UDP_CLASS_DISCORD_DISCOVERY, 1);
                    }
                    UdpProtoClass::RakNet => {
                        self.increment(METRIC_UDP_CLASS_RAKNET, 1);
                    }
                    UdpProtoClass::Quic | UdpProtoClass::Unknown => {}
                }
                if proto_class.is_voice_discovery() {
                    if let Some(entry) = self.flows.get_or_create(flow_key, started) {
                        entry.observe_udp_proto_class(proto_class);
                    }
                }
                if datagram.header.dst_port == QUIC_PORT {
                    let is_voice_flow = self
                        .flows
                        .lookup(&flow_key, started)
                        .is_some_and(FlowEntry::is_udp_voice);
                    if !is_voice_flow {
                        self.maybe_send_udp_silence_icmp(&packet, flow_key, started);
                    }
                    if let Some(config) = self.config.quic.as_ref() {
                        let outcome = Self::quic_outcome(
                            config,
                            &mut self.quic_flows,
                            &mut self.last_quic_full_prune,
                            &view,
                            datagram.payload,
                            started,
                        );
                        return self.process_quic(packet, outcome);
                    }
                }
                if let Some(config) = self.config.quic.as_ref() {
                    // Discord voice branch: fakes are separate impostor
                    // datagrams and the captured packet is forwarded unchanged.
                    if let Some(profile) = config.voice {
                        // Only discovery/STUN/RakNet announcements are decoyed;
                        // media keeps the direct path and is not a fail-open case.
                        if voice_fake::is_voice_port(datagram.header.dst_port)
                            && (proto_class.is_voice_discovery()
                                || voice_fake::is_discovery_payload(datagram.payload))
                        {
                            let fakes = voice_fake::fake_datagrams(&view, profile);
                            return self.process_voice(
                                packet,
                                fakes,
                                profile.delay_ms(),
                                config.udplen_increment,
                            );
                        }
                    }
                }
            } else if packet.addr.direction == PacketDirection::Inbound {
                let flow_key = view.flow_key().reversed();
                if let Some(entry) = self.flows.entry_mut(&flow_key, started) {
                    if entry.observe_udp_server_reply() {
                        self.increment(METRIC_UDP_VOICE_REPLY, 1);
                    }
                }
                if datagram.header.src_port == QUIC_PORT {
                    if let Some(state) = self.udp_silence_flows.get_mut(&flow_key) {
                        state.last_seen = started;
                        state.last_reply_at = Some(started);
                        state.outbound_packets = 0;
                        state.first_outbound_at = started;
                    }
                }
            }
            return self.forward(packet);
        }

        if !view.is_tcp() {
            return self.forward(packet);
        }

        if packet.addr.direction == PacketDirection::Inbound {
            // Входящий пакет — только observer-свидетельство. Он уходит direct
            // байт-в-байт до любой записи исхода: сбой observer'а не может
            // задержать или потерять reinject. Очередь и pin не создаются.
            let Some(tcp) = view.tcp() else {
                return self.forward(packet);
            };
            let flow = view.flow_key().reversed();
            let flags = tcp.header.flags;
            let payload = tcp.payload;
            let payload_bytes = payload.len();
            if self.inbound_cutoff_allows_fast_direct(
                &flow,
                tcp.header.src_port,
                flags,
                payload_bytes,
                started,
            ) {
                self.increment_id(CounterId::FastDirect, 1);
                return self.forward(packet);
            }
            let evidence = inbound_evidence(&view);
            let mss = view.tcp_mss();
            let ttl = view.ttl();
            let server_hello_total =
                looks_like_server_hello(payload).then(|| server_hello_record_total(payload));
            let alert = is_tls_alert(payload);
            let relevant_port = matches!(tcp.header.src_port, HTTP_PORT | TLS_PORT);
            let established = self
                .flows
                .lookup(&flow, started)
                .is_some_and(|entry| entry.has_payload());
            let is_override = self.is_override_flow(&flow);
            let http_redirect = !is_override
                && tcp.header.src_port == HTTP_PORT
                && payload_bytes > 0
                && adpi_packet::http::parse_http_redirect(payload)
                    .ok()
                    .is_some_and(|redirect| {
                        let flow_rule = self.verdicts.rule_for(&flow);
                        let flow_host = match flow_rule.as_ref() {
                            Some(RuleKey::Domain(domain)) => Some(domain.as_str()),
                            _ => None,
                        };
                        is_dpi_redirect_location(redirect.location, flow_host)
                    });
            if self.config.drop_injected_rst
                && !is_override
                && relevant_port
                && matches!(evidence, Some(InboundEvidence::Reset))
                && matches!(flow.dst_ip, IpAddr::V4(_))
            {
                let had_hello =
                    catch_unwind(AssertUnwindSafe(|| self.health.has_hello(flow, started)))
                        .unwrap_or(false);
                if had_hello && self.verdicts.peek_reset_origin(&flow, ttl) == RstOrigin::Injector {
                    self.sink.discard(&packet);
                    self.increment("pipeline.tcp.rst_dropped", 1);
                    return Ok(PipelineStep::Dropped);
                }
            }
            let result = self.forward(packet);
            self.maybe_reap_handshakes(started);
            if let Some(mss) = mss {
                self.observe_inbound_mss(&flow, mss, started);
            }
            if relevant_port && !is_override {
                if flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN)
                    == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                {
                    self.observe_health(TcpObservation::SynAck { flow, ttl }, started);
                    if let IpAddr::V4(ip) = flow.dst_ip {
                        self.verdicts.on_synack(flow, ip, ttl, started);
                    }
                }
                if let Some(evidence) = evidence {
                    let observation = match evidence {
                        InboundEvidence::Reset => {
                            let had_hello = catch_unwind(AssertUnwindSafe(|| {
                                self.health.has_hello(flow, started)
                            }))
                            .unwrap_or(false);
                            if had_hello {
                                TcpObservation::Reset { flow, ttl }
                            } else if established {
                                TcpObservation::RstUnclassified { flow }
                            } else {
                                TcpObservation::ConnectReset { flow, ttl }
                            }
                        }
                        InboundEvidence::ServerHello => TcpObservation::ServerHello { flow, ttl },
                    };
                    // P2 держит свидетельства только по IPv4-адресам:
                    // события IPv6 не должны попадать в таблицу (иначе каждое
                    // из них считалось бы поздним).
                    if matches!(flow.dst_ip, IpAddr::V4(_)) {
                        if matches!(&observation, TcpObservation::Reset { .. }) {
                            let origin_before = self.verdicts.reset_origin(&flow);
                            let was_local = origin_before == Some(RstOrigin::Local);
                            let verdict = self.verdicts.on_reset(flow, ttl, started);
                            self.count_verdict(&flow, verdict, started);
                            // One count per newly classified RST, not per
                            // retransmission: the origin is sticky per flow.
                            let origin_after = self.verdicts.reset_origin(&flow);
                            if origin_before != origin_after {
                                if let Some(origin) = origin_after {
                                    let counter = match origin {
                                        RstOrigin::Injector => "detect.rst_origin.injector",
                                        RstOrigin::Server => "detect.rst_origin.server",
                                        RstOrigin::Local => "detect.rst_origin.local",
                                        RstOrigin::Unknown => "detect.rst_origin.unknown",
                                    };
                                    self.increment(counter, 1);
                                }
                            }
                            // Повторный local-RST того же потока не считается
                            // вторым наблюдением.
                            if !was_local
                                && self.verdicts.reset_origin(&flow) == Some(RstOrigin::Local)
                            {
                                self.increment("detect.local_reset", 1);
                            }
                        }
                        if matches!(&observation, TcpObservation::ServerHello { .. }) {
                            self.verdicts.on_server_hello(flow, started);
                            if flow.dst_port == TLS_PORT {
                                if let Some(total) = server_hello_total {
                                    let staged = self.traffic.on_server_hello(
                                        flow,
                                        payload_bytes,
                                        total,
                                        started,
                                    );
                                    if !staged {
                                        let reason =
                                            if self.verdicts.is_recent_hello(&flow, started) {
                                                TrafficAttribution::LateEvent
                                            } else {
                                                TrafficAttribution::Unclassified
                                            };
                                        self.traffic.on_loss(reason);
                                    }
                                }
                            }
                        }
                    }
                    self.observe_health(observation, started);
                }
                if alert {
                    if matches!(flow.dst_ip, IpAddr::V4(_)) {
                        self.verdicts.on_server_alert(flow, started);
                    }
                    self.observe_health(TcpObservation::Alert { flow, ttl }, started);
                }
                if payload_bytes > 0 {
                    if matches!(flow.dst_ip, IpAddr::V4(_)) {
                        if flow.dst_port == TLS_PORT && server_hello_total.is_none() {
                            let staged =
                                self.traffic.on_server_payload(flow, payload_bytes, started);
                            if !staged {
                                // No staging is never silence, and the reason
                                // distinguishes ordinary unclassified traffic
                                // from a late event of a flow that was known.
                                let reason = if self.verdicts.is_recent_hello(&flow, started) {
                                    TrafficAttribution::LateEvent
                                } else {
                                    TrafficAttribution::Unclassified
                                };
                                self.traffic.on_loss(reason);
                            }
                        }
                        // Поток без Hello (порт 80, IP-правило, старт службы
                        // при живых соединениях) не классифицирован: его байты
                        // не считаются поздним событием вытесненного потока.
                        let classified = self.verdicts.is_recent_hello(&flow, started)
                            || catch_unwind(AssertUnwindSafe(|| {
                                self.health.has_hello(flow, started)
                            }))
                            .unwrap_or(false);
                        let verdict = self.verdicts.on_app_bytes_seen(
                            flow,
                            payload_bytes,
                            started,
                            classified,
                        );
                        self.count_verdict(&flow, verdict, started);
                        if http_redirect {
                            self.count_verdict(&flow, Some(Verdict::DpiRedirect), started);
                        }
                        self.record_goodput_server(flow, payload_bytes as u64, started);
                    } else if payload_bytes > 0 && flow.dst_port == TLS_PORT {
                        // IPv6 has no TLS traffic identity: it is a reason.
                        self.traffic.on_loss(TrafficAttribution::Ipv6);
                    }
                    self.observe_health(
                        TcpObservation::AppBytes {
                            flow,
                            bytes: payload_bytes,
                        },
                        started,
                    );
                }
            }
            if !is_override {
                if flags & TCP_FLAG_RST != 0 {
                    self.traffic.on_rst(flow);
                } else if flags & TCP_FLAG_FIN != 0 {
                    self.traffic.on_fin(flow, true, started);
                }
                if let Some(evidence) = evidence {
                    self.record_inbound_evidence(flow, evidence, started);
                }
            }
            return result;
        }

        let tcp = match view.tcp() {
            Some(tcp) => tcp,
            None => return self.forward(packet),
        };
        if !matches!(tcp.header.dst_port, HTTP_PORT | TLS_PORT) {
            return self.forward(packet);
        }
        let key = view.flow_key();
        let payload = tcp.payload;

        // Ограниченный осмотр потока: после лимита решённый поток уходит
        // direct без классификации, traffic, verdicts, health, resolver и
        // стратегии. Ноль отключает ветку и сохраняет прежнее поведение.
        if self.cutoff_allows_fast_direct(&key, tcp.header.flags, payload.len(), started) {
            self.increment_id(CounterId::FastDirect, 1);
            return self.forward(packet);
        }
        self.maybe_reap_handshakes(started);
        let is_override = self.is_override_flow(&key);
        if !is_override && key.dst_port == TLS_PORT && !payload.is_empty() {
            if matches!(key.dst_ip, IpAddr::V4(_)) {
                if self.traffic.on_client_payload(key, payload, started)
                    == crate::traffic::ClientTraffic::Missing
                    && self.verdicts.has_server_hello(&key)
                {
                    // Before the ServerHello a ClientHello tail is not a
                    // loss: the boundary is unknown, not missed. After it a
                    // non-hello payload without staging is late. Once the
                    // evidence itself is gone the bytes are indistinguishable
                    // from a hello copy, so the client side stays silent; the
                    // server side, where the boundary is observed, still
                    // reports Unclassified.
                    self.traffic.on_loss(TrafficAttribution::LateEvent);
                }
            } else {
                self.traffic.on_loss(TrafficAttribution::Ipv6);
            }
        }
        if !is_override && tcp.header.is_syn() {
            // Сбрасываем привязку ledger до любой ветки, включая interrupt_hold.
            self.observe_health(
                TcpObservation::Syn {
                    flow: key,
                    seq: tcp.header.seq,
                },
                started,
            );
            // P2 хранит свидетельства только для IPv4-адреса назначения.
            if let IpAddr::V4(ip) = key.dst_ip {
                // Новое воплощение 4-tuple: старое ConnEvidence движок
                // удаляет сам, зеркала состояния больше нет.
                if self.verdicts.on_syn(key, ip, tcp.header.seq, started) {
                    self.traffic.on_flow_reused(key);
                }
            }
        }
        if !is_override && matches!(key.dst_ip, IpAddr::V4(_)) && !payload.is_empty() {
            self.record_goodput_client(key, payload.len() as u64, started);
        }
        if !is_override && key.dst_port == TLS_PORT && matches!(key.dst_ip, IpAddr::V4(_)) {
            // TLS 1.3 шифрует всё после ServerHello, поэтому Finished тоже
            // приходит record type 23; preconnect/0-RTT отсекает ServerHello.
            if payload
                .first()
                .is_some_and(|kind| *kind == TLS_CONTENT_TYPE_APPLICATION_DATA)
                && self.verdicts.has_server_hello(&key)
            {
                let outcome = self.verdicts.on_client_app_data(
                    key,
                    tcp.header.seq,
                    payload.len().saturating_sub(TLS_RECORD_HEADER_LEN),
                    started,
                );
                if outcome.first_payload {
                    self.increment("detect.client_payload", 1);
                }
                self.count_verdict(&key, outcome.verdict, started);
            }
            if is_client_certificate_alert(payload) {
                self.increment("detect.client_cert_alert", 1);
                let verdict = self.verdicts.on_client_cert_alert(key, started);
                self.count_verdict(&key, verdict, started);
            }
        }
        let close_flags = tcp.header.flags & (TCP_FLAG_FIN | TCP_FLAG_RST);
        let abort_observes = !is_override
            && close_flags != 0
            && self
                .pending_handshakes
                .get(&key)
                .is_some_and(|pending| pending.observes);
        if abort_observes {
            self.observe_health(TcpObservation::ClientAbort { flow: key }, started);
        }
        if close_flags != 0 {
            if is_override {
                self.pending_handshakes.remove(&key);
                self.complete_flow(&key);
            } else {
                if close_flags & TCP_FLAG_RST != 0 {
                    self.traffic.on_rst(key);
                } else {
                    self.traffic.on_fin(key, false, started);
                }
                self.observe_close_verdicts(key, close_flags, abort_observes, started);
            }
        }
        // B9/B13: удержанный поток не классифицируется. Контрольный флаг или
        // истёкший дедлайн сначала выталкивают удержание в FIFO.
        if self.flow_is_holding(&key) {
            let control = tcp.header.flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0;
            let expired = self
                .held_deadline(&key)
                .is_some_and(|deadline| started >= deadline);
            if control || expired {
                return self.interrupt_hold(
                    &key,
                    &packet,
                    tcp.header.seq,
                    tcp.header.flags,
                    view.tcp_mss(),
                    started,
                );
            }
        }
        if tcp.header.is_syn() {
            self.reset_reused_flow(&key, tcp.header.seq.wrapping_add(1), started);
        }

        if let Some(sticky) = self.direct_flows.get(&key).copied() {
            if sticky.until > started {
                if self.flush_held_flow(&key) {
                    self.pending_delivery.push_back(PendingDelivery::Original {
                        packet,
                        flushed: false,
                        fail_open: None,
                    });
                    self.increment_id(CounterId::StickyDirect, 1);
                    return Ok(PipelineStep::Held);
                }
                self.increment_id(CounterId::StickyDirect, 1);
                return self.forward(packet);
            }
            self.direct_flows.remove(&key);
        }

        if self.pending_handshakes.contains_key(&key) {
            let retransmit = self
                .pending_handshakes
                .get_mut(&key)
                .is_some_and(|pending| {
                    pending.last_seen = started;
                    pending.note_retransmission(tcp.header.seq, payload, packet.addr.timestamp)
                });
            let _ = self.flows.get_or_create(key, started);
            let result = self.forward(packet);
            if retransmit {
                self.record_pending_outcome(key, HandshakeOutcome::Retransmit, started);
            }
            return result;
        }
        let seq = if tcp.header.is_syn() {
            tcp.header.seq.wrapping_add(1)
        } else {
            tcp.header.seq
        };
        {
            let Some(entry) = self.flows.get_or_create(key, started) else {
                self.increment_id(CounterId::FlowOverflow, 1);
                return self.forward(packet);
            };
            if tcp.header.is_syn() {
                entry.observe_syn(tcp.header.seq);
                entry.observe_client_mss(view.tcp_mss());
            }
        }

        // Opt-in syndata path on pure client SYN: strictly fail-open and read-only
        // with respect to selector state and FlowTable classification.
        if self.config.strategies.has_syndata()
            && tcp.header.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST)
                == TCP_FLAG_SYN
            && payload.is_empty()
        {
            let cached_domain = self.clock_wall_ms().and_then(|now_ms| {
                classify_by_ip_at(&self.resolver, view.ip().dst(), now_ms)
                    .domain()
                    .cloned()
            });
            let peeked = match view.ipv4() {
                Some(ipv4) => catch_unwind(AssertUnwindSafe(|| {
                    self.controller
                        .peek_strategy(cached_domain.as_ref(), ipv4.dst, started)
                })),
                None => Ok(None),
            };
            if let Ok(Some(strategy_id)) = peeked {
                if let Some(strategy) = self.config.strategy(&strategy_id).cloned() {
                    if matches!(strategy.profile, StrategyProfile::SynData(_)) {
                        let mss = view.tcp_mss().map_or(DEFAULT_MSS, usize::from);
                        let plan = catch_unwind(AssertUnwindSafe(|| strategy.apply(&view)))
                            .ok()
                            .and_then(|plan| {
                                if plan.is_fail_open() {
                                    None
                                } else {
                                    limit_plan(plan, mss)
                                }
                            });
                        if let Some(plan) = plan {
                            if let Some(first) = plan.outputs.first() {
                                let address = output_address(first);
                                match self.deliver_parts(&first.bytes, &address) {
                                    Ok(()) => {
                                        self.increment_id(CounterId::Injected, 1);
                                        if let Some(domain) = cached_domain.as_ref() {
                                            self.record_decision(
                                                &key,
                                                domain,
                                                Some(&strategy_id),
                                                "syndata",
                                            );
                                        }
                                        return Ok(PipelineStep::Injected(plan));
                                    }
                                    Err(DeliveryError::Failed(_)) => {
                                        self.increment_id(CounterId::SinkErrors, 1);
                                        return self.forward(packet);
                                    }
                                    Err(DeliveryError::Panicked) => {
                                        return self.forward(packet);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let classified;
        let has_pending;
        let origin;
        {
            let tracked = self.flows.lookup(&key, started);
            origin = tracked.and_then(FlowEntry::origin);
            classified = tracked.is_some_and(FlowEntry::is_classified);
            has_pending = tracked.is_some_and(FlowEntry::has_pending_handshake);
        }
        // IP-литерал в Host или SNI — законченный ответ без домена: resolver
        // fallback не должен подменить его кэшем по IP назначения.
        let segment = segment_outcome(key.dst_port, payload);
        let incomplete = matches!(segment, SegmentOutcome::Incomplete);
        let non_domain = matches!(segment, SegmentOutcome::NonDomain);

        // B9: пока поток удерживается, выполняется только добавление байт и
        // проверки границ; классификация откладывается до полной записи.
        let mut held_complete = false;
        if self.flow_is_holding(&key) {
            // Чистый ACK не является частью ClientHello и не должен теряться:
            // он уходит сразу, а удержание данных продолжается.
            if payload.is_empty() {
                return self.forward(packet);
            }
            let before = self.held_payload_len(&key);
            let observed =
                self.observe_held_segment(&key, &packet, seq, payload, tcp.header.flags, started);
            let added = self.held_payload_len(&key).saturating_sub(before);
            if !self.account_held_bytes(&key, added, started) {
                return Ok(PipelineStep::Held);
            }
            match observed {
                SegmentedObserve::Duplicate
                | SegmentedObserve::Held
                | SegmentedObserve::Tracked => return Ok(PipelineStep::Held),
                SegmentedObserve::Complete => {
                    held_complete = self.flow_is_holding(&key);
                    if !self.evict_held_over_cap(&key, started) {
                        return Ok(PipelineStep::Held);
                    }
                }
                SegmentedObserve::Broken => {
                    return self.held_invalid(&key, &packet, started);
                }
            }
        } else if key.dst_port == TLS_PORT
            && !payload.is_empty()
            // TFO SYN+payload несёт данные до установления соединения. Удержание
            // переписало бы сам SYN-сегмент, поэтому такой пакет идёт direct.
            && !tcp.header.is_syn()
            && !classified
            && !has_pending
            && origin.is_some_and(|origin| seq.wrapping_sub(origin) == 0)
            && incomplete
            && self.begin_hold(&key, &packet, payload, tcp.header.flags, started)
        {
            return Ok(PipelineStep::Held);
        }

        let mut update = FlowUpdate::Unchanged;
        if held_complete {
            if key.dst_port == TLS_PORT
                && !classified
                && self
                    .segmented_client_hellos
                    .get(&key)
                    .and_then(|state| state.held.as_ref())
                    .and_then(|held| client_hello_info(&held.payload).ok())
                    .is_some_and(|info| info.has_ech)
            {
                self.increment_id(CounterId::TlsEchSeen, 1);
            }
            let segments = self.held_segments(&key);
            if let Some(entry) = self.flows.entry_mut(&key, started) {
                for (segment_seq, segment_payload) in segments {
                    update = entry.observe_segment(segment_seq, &segment_payload);
                }
            }
        } else {
            if key.dst_port == TLS_PORT && !classified && !payload.is_empty() {
                if let Ok(info) = client_hello_info(payload) {
                    if info.has_ech {
                        self.increment_id(CounterId::TlsEchSeen, 1);
                    }
                }
            }
            if let Some(entry) = self.flows.entry_mut(&key, started) {
                update = entry.observe_segment(seq, payload);
            }
        }

        if !held_complete {
            self.observe_segmented_client_hello(
                &key,
                seq,
                payload,
                tcp.header.flags,
                started,
                &segment,
            );
        }

        let tracked = self.flows.lookup(&key, started);
        let mut domain = tracked.and_then(|entry| entry.domain()).cloned();
        // Resolver — резервный источник, SNI и Host всегда важнее. Поэтому он
        // применяется только к первому сегменту данных потока (seq == origin) и
        // только пока пересборка handshake не начата. Средний сегмент
        // ClientHello сам по себе Unclassified, и без этих условий кэш
        // закрепил бы за потоком чужой домен навсегда.
        let resolver_eligible = tracked.is_some_and(|entry| {
            entry
                .origin()
                .is_some_and(|origin| seq.wrapping_sub(origin) == 0)
                && entry.accepts_handshake()
                && !entry.has_pending_handshake()
        });
        if domain.is_none()
            && resolver_eligible
            && !payload.is_empty()
            && !incomplete
            && !non_domain
        {
            // Без wall clock свежесть записи неизвестна: fallback пропускается,
            // пакет уходит direct. 0 вместо времени означал бы «очень старая
            // запись» и мог бы привести к чужому домену.
            if let Some(now_ms) = self.clock_wall_ms() {
                let cached = classify_by_ip_at(&self.resolver, view.ip().dst(), now_ms);
                if cached.is_known() {
                    domain = cached.domain().cloned();
                    update = self.flows.update(key, started, cached);
                }
            }
        }

        // IPv4 CIDR rules are the last fallback: SNI/Host and a fresh resolver
        // observation both win because this runs only while the domain is
        // still unknown. A Host/SNI that is an IP literal is a final answer
        // (`non_domain`), so it never selects a CIDR rule. The controller owns
        // the CIDR index; the pipeline only passes the destination address and
        // never holds a copy of the rule list.
        let mut ip_decision = None;
        let dst_ipv4 = view.ipv4().map(|header| header.dst);
        if domain.is_none()
            && resolver_eligible
            && !payload.is_empty()
            && !incomplete
            && !non_domain
        {
            if let Some(dst) = dst_ipv4 {
                self.note_ip_verdicts(dst, started);
                match catch_unwind(AssertUnwindSafe(|| {
                    self.controller.decide_ip(&key, dst, started)
                })) {
                    Ok(decision) => ip_decision = decision,
                    Err(_) => {
                        // Same contract as the domain decide_at panic: release the
                        // pin, drop the pending handshake, forward the original and
                        // record the policy_panic decision. The key is known from
                        // the destination even though the decision never returned.
                        let rule_key = RuleKey::ipv4(dst);
                        let domain = rule_key.display_domain();
                        return self.fail_open_direct(
                            &key,
                            &domain,
                            None,
                            REASON_POLICY_PANIC,
                            packet,
                        );
                    }
                }
            }
        }
        let (domain, rule_key, ip_decision) = match (domain, ip_decision) {
            (Some(domain), _) => {
                let rule_key = RuleKey::domain(domain.clone());
                (domain, rule_key, None)
            }
            (None, Some(ip_decision)) => {
                // The key type is private and the constructor pins it to IPv4,
                // but a custom controller can still name a different address.
                // Never trust the returned key for state or audit: a mismatch
                // is a policy contract violation and must fail open.
                let Some(dst) = dst_ipv4 else {
                    let domain = ip_decision.key().display_domain();
                    return self.fail_open_direct(
                        &key,
                        &domain,
                        None,
                        REASON_POLICY_KEY_MISMATCH,
                        packet,
                    );
                };
                let destination = RuleKey::ipv4(dst);
                if ip_decision.key() != &destination {
                    let domain = destination.display_domain();
                    return self.fail_open_direct(
                        &key,
                        &domain,
                        None,
                        REASON_POLICY_KEY_MISMATCH,
                        packet,
                    );
                }
                let domain = destination.display_domain();
                (domain, destination, Some(ip_decision.decision))
            }
            (None, None) => {
                if self.flush_held_direct(&key) {
                    return Ok(PipelineStep::Held);
                }
                return self.forward(packet);
            }
        };
        if ip_decision.is_none() && update != FlowUpdate::Classified {
            if self.flush_held_direct(&key) {
                return Ok(PipelineStep::Held);
            }
            return self.forward(packet);
        }

        // Пересборка разрешена только для одного непрерывного TLS ClientHello.
        // HTTP, перестановки, повторы, перекрытия, лишние записи и усечённые
        // формы остаются direct; причина отделена от transform_fail_open.
        let reassembled = self
            .flows
            .lookup(&key, started)
            .and_then(FlowEntry::classification)
            .is_some_and(|classification| classification.evidence.is_reassembled());
        if reassembled
            && !(key.dst_port == TLS_PORT
                && self
                    .segmented_client_hellos
                    .get(&key)
                    .is_some_and(SegmentedClientHello::is_safe))
        {
            return self.fail_open_direct(
                &key,
                &domain,
                None,
                REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                packet,
            );
        }

        let Some(now) = self.clock_now() else {
            self.flows.remove(&key);
            let held = self.flush_held_flow(&key);
            self.mark_direct(key, origin, started);
            if held {
                return Ok(PipelineStep::Held);
            }
            return self.forward(packet);
        };
        let elapsed = now.saturating_sub(started);
        if self.config.handshake_budget.is_zero() || elapsed > self.config.handshake_budget {
            self.increment(METRIC_TIME_BUDGET_EXCEEDED, 1);
            self.flows.remove(&key);
            let held = self.flush_held_flow(&key);
            self.mark_direct(key, origin, started);
            if held {
                return Ok(PipelineStep::Held);
            }
            return self.forward(packet);
        }

        let handshake_capacity = self
            .config
            .handshake_capacity
            .min(self.config.flow_capacity);
        if self.pending_handshakes.len() >= handshake_capacity {
            // Capacity pressure frees expired observed TLS pins first. A full
            // sweep here would steal a stale HTTP pin before reset_reused_flow
            // can report pipeline.flow_reuse, so it stays the second step and
            // runs only when the map is still full.
            self.prune_at(started, true);
        }
        if self.pending_handshakes.len() >= handshake_capacity {
            self.prune_at(started, false);
        }
        if self.pending_handshakes.len() >= handshake_capacity {
            self.increment(METRIC_HANDSHAKE_OVERFLOW, 1);
            let held = self.flush_held_flow(&key);
            self.mark_direct(key, origin, started);
            if held {
                return Ok(PipelineStep::Held);
            }
            return self.forward(packet);
        }

        if let IpAddr::V4(ip) = key.dst_ip {
            self.note_ip_verdicts(ip, started);
        }
        let is_ip_decision = ip_decision.is_some();
        let decision = match ip_decision {
            Some(decision) => decision,
            None => match catch_unwind(AssertUnwindSafe(|| {
                self.controller.decide_at(&key, Some(&domain), started)
            })) {
                Ok(decision) => decision,
                Err(_) => {
                    return self.fail_open_direct(&key, &domain, None, REASON_POLICY_PANIC, packet);
                }
            },
        };
        if !is_ip_decision {
            if let Some(evidence) = self
                .flows
                .lookup(&key, started)
                .and_then(FlowEntry::classification)
                .map(|classification| classification.evidence)
            {
                self.controller.note_domain_evidence(&domain, evidence);
            }
        }
        let is_probe = matches!(decision, Decision::Probe(_));
        let strategy_id = match decision {
            Decision::Direct | Decision::Quarantine(_) => {
                if self.flush_held_flow(&key) {
                    self.mark_direct(key, origin, started);
                    return Ok(PipelineStep::Held);
                }
                self.mark_direct(key, origin, started);
                return self.forward(packet);
            }
            Decision::Apply(id) | Decision::Probe(id) => id,
        };
        // An active pin keeps the exact strategy object it captured. A
        // same-id config apply replaces the registry entry but must not change
        // the profile used by this flow; new flows resolve from the new
        // registry. The strategy is immutable and shared by `Arc`, never
        // cloned or mutated.
        let strategy = match self.pinned_strategies.get(&key) {
            Some(pinned) if pinned.id == strategy_id => Arc::clone(pinned),
            _ => match self.config.strategy(&strategy_id) {
                Some(current) => Arc::clone(current),
                None => {
                    self.increment(METRIC_UNKNOWN_STRATEGY, 1);
                    let held = self.flow_is_holding(&key);
                    self.complete_flow(&key);
                    self.mark_direct(key, origin, started);
                    if held {
                        return Ok(PipelineStep::Held);
                    }
                    return self.forward(packet);
                }
            },
        };
        self.pinned_strategies.insert(key, Arc::clone(&strategy));

        #[cfg(debug_assertions)]
        let test_transform_panic = std::mem::take(&mut self.test_transform_panic);

        // MSS ограничивает выпущенные сегменты пересобранного ClientHello.
        let mss = self
            .flows
            .lookup(&key, started)
            .and_then(FlowEntry::mss)
            .map_or(DEFAULT_MSS, usize::from);

        // Длина выпущенного хвоста: счётчик растёт только после того, как план
        // принят limit_plan; отклонённый план хвост не выпускает.
        let ctx = self.apply_context(&key, &rule_key);
        let mut held_tail_bytes = 0_usize;
        let plan = if held_complete {
            // Все сегменты первого полёта ещё в pipeline: можно переписать
            // сообщение целиком по профилю стратегии.
            match self.held_release_plan_with_context(&key, &strategy, mss, ctx) {
                Some((plan, tail_bytes)) => {
                    held_tail_bytes = tail_bytes;
                    plan
                }
                None => {
                    return self.fail_open_direct(
                        &key,
                        &domain,
                        Some(&strategy_id),
                        REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                        packet,
                    );
                }
            }
        } else if reassembled {
            // MVP-стратегии получают полный ClientHello в одном пакете. Для
            // последнего фрагмента безопасен только TCP split: он не меняет
            // TLS-bytes и не отправляет уже прошедшие фрагменты повторно.
            let StrategyProfile::TcpSplit(profile) = &strategy.profile else {
                return self.fail_open_direct(
                    &key,
                    &domain,
                    Some(&strategy_id),
                    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                    packet,
                );
            };
            // split_at остаётся относительным к началу ClientHello. Для tail
            // он должен попасть внутрь последнего фрагмента; точка в уже
            // отправленном префиксе не может быть исправлена задним числом.
            let (local_split, unavailable_reason) = match self.segmented_client_hellos.get(&key) {
                Some(state) => {
                    let tail_offset = state.total_len.saturating_sub(payload.len());
                    let split_at = profile.split_at();
                    if split_at <= tail_offset {
                        (None, Some(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED_PREFIX))
                    } else if split_at >= state.total_len {
                        (None, Some(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED))
                    } else {
                        (Some(split_at - tail_offset), None)
                    }
                }
                None => (None, Some(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED)),
            };
            if let Some(reason) = unavailable_reason {
                return self.fail_open_direct(&key, &domain, Some(&strategy_id), reason, packet);
            }
            let Some(local_split) = local_split else {
                return self.fail_open_direct(
                    &key,
                    &domain,
                    Some(&strategy_id),
                    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                    packet,
                );
            };
            match split_final_tcp_fragment(&view, local_split) {
                Some(plan) => plan,
                None => {
                    return self.fail_open_direct(
                        &key,
                        &domain,
                        Some(&strategy_id),
                        REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                        packet,
                    );
                }
            }
        } else {
            match catch_unwind(AssertUnwindSafe(|| {
                // Test-only injection: a panicking transform must reach the
                // same fail-open arm as a real strategy panic.
                #[cfg(debug_assertions)]
                assert!(!test_transform_panic, "test-only transform panic");
                strategy.apply_with_context(&view, ctx)
            })) {
                Ok(plan) => plan,
                Err(_) => {
                    return self.fail_open_direct(
                        &key,
                        &domain,
                        Some(&strategy_id),
                        REASON_TRANSFORM_PANIC,
                        packet,
                    );
                }
            }
        };
        if plan.is_fail_open() {
            if held_complete {
                return self.fail_open_direct(
                    &key,
                    &domain,
                    Some(&strategy_id),
                    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
                    packet,
                );
            }
            self.complete_flow(&key);
            self.pending_handshakes.remove(&key);
            let result = self.forward(plan.original);
            let reason = match &result {
                Ok(PipelineStep::Forwarded(_)) => REASON_TRANSFORM_FAIL_OPEN,
                _ => REASON_TRANSFORM_SINK_ERROR,
            };
            self.count_fail_open(reason, result.is_ok());
            self.record_decision(&key, &domain, Some(&strategy_id), reason);
            return result;
        }
        let plan = match limit_plan(plan, mss) {
            Some(plan) => plan,
            None => {
                return self.fail_open_direct(
                    &key,
                    &domain,
                    Some(&strategy_id),
                    REASON_TRANSFORM_SEGMENTATION,
                    packet,
                );
            }
        };
        // План принят: только теперь выпущенный хвост реально уйдёт на провод.
        // Счётчик не зависит от доставки, поэтому повторная попытка отправки
        // того же плана не увеличит его второй раз.
        if let Ok(tail_bytes) = u64::try_from(held_tail_bytes) {
            if tail_bytes > 0 {
                self.increment_id(CounterId::ReassemblyTailBytes, tail_bytes);
            }
        }
        self.take_segmented(&key);
        // Пересобранный tail не имеет одиночной идентичности ClientHello,
        // поэтому ретрансмиссией не считается: только success/reset/timeout.
        let client_hello = if reassembled {
            None
        } else {
            ClientHelloId::from_segment(seq, payload, packet.addr.timestamp)
        };
        let is_override = self.is_override_flow(&key);
        // Capture probe ownership while the pin is still alive: a Timeout may
        // be published after the selector's pin TTL released it.
        let probe_ownership = if is_override {
            FlowProbeOwnership::default()
        } else {
            catch_unwind(AssertUnwindSafe(|| {
                self.controller.flow_probe_ownership(&key)
            }))
            .unwrap_or_default()
        };
        if key.dst_port == TLS_PORT && !is_override {
            self.observe_health(
                TcpObservation::Hello {
                    flow: key,
                    key: rule_key.clone(),
                    strategy: strategy_id.clone(),
                },
                started,
            );
            self.verdicts
                .on_hello(key, rule_key.clone(), strategy_id.clone(), started);
            if let IpAddr::V4(ip) = key.dst_ip {
                self.traffic
                    .on_hello(key, &rule_key, ip, &strategy_id, started);
            }
        }
        self.pending_handshakes.insert(
            key,
            PendingHandshake::new(
                started,
                rule_key,
                strategy_id.clone(),
                key.dst_port == TLS_PORT && !is_override,
                client_hello,
                probe_ownership,
                self.network_generation,
            ),
        );
        let held_release = held_complete;
        let result = if held_release {
            Ok(self.enqueue_release(key, plan))
        } else {
            self.inject(plan)
        };
        let reason = match &result {
            Ok(PipelineStep::Held) if held_release => {
                if is_probe {
                    REASON_STRATEGY_PROBE_REASSEMBLED
                } else {
                    REASON_STRATEGY_APPLIED_REASSEMBLED
                }
            }
            Ok(PipelineStep::Injected(_)) if reassembled => {
                if is_probe {
                    REASON_STRATEGY_PROBE_REASSEMBLED
                } else {
                    REASON_STRATEGY_APPLIED_REASSEMBLED
                }
            }
            Ok(PipelineStep::Injected(_)) => {
                if is_probe {
                    REASON_STRATEGY_PROBE
                } else {
                    REASON_STRATEGY_APPLIED
                }
            }
            Ok(PipelineStep::Forwarded(_)) => REASON_TRANSFORM_FAIL_OPEN,
            // inject не возвращает Shutdown; успешный не-Injected исход — fail-open.
            Ok(_) => REASON_TRANSFORM_FAIL_OPEN,
            Err(_) => REASON_TRANSFORM_SINK_ERROR,
        };
        self.count_fail_open(reason, result.is_ok());
        self.record_decision(&key, &domain, Some(&strategy_id), reason);
        let delivered = matches!(&result, Ok(PipelineStep::Injected(_))) || held_release;
        if !delivered {
            self.complete_flow(&key);
            self.pending_handshakes.remove(&key);
        }
        result
    }

    /// Handles one opt-in outbound UDP/443 datagram.
    ///
    /// The original datagram is never modified in place. An allowlisted
    /// decrypted SNI sends the configured fakes first and then the original
    /// once, or, when fragmentation is configured, the two IPv4 fragments that
    /// carry it. Any failure on the way keeps fail-open absolute: the original
    /// is still delivered exactly once and the fake burst is abandoned, unless
    /// a fragment already reached the sink, in which case the original is not
    /// retried and the partial delivery is reported.
    /// Emits a rate-limited local synthetic ICMPv4 Port Unreachable when a
    /// non-voice QUIC/UDP flow hits `udp_silence`. Always fails open if the
    /// packet cannot be built or delivered.
    fn maybe_send_udp_silence_icmp(
        &mut self,
        packet: &PacketRecord,
        flow_key: FlowKey,
        now: Duration,
    ) {
        let Some(cfg) = self.udp_silence else {
            return;
        };
        if self.udp_silence_flows.len() >= MAX_QUIC_FLOWS
            && !self.udp_silence_flows.contains_key(&flow_key)
        {
            let prune_due = self
                .last_udp_silence_prune
                .is_none_or(|last| now.saturating_sub(last) >= QUIC_FULL_PRUNE_INTERVAL);
            if prune_due {
                self.last_udp_silence_prune = Some(now);
                self.udp_silence_flows
                    .retain(|_, state| now.saturating_sub(state.last_seen) < QUIC_FLOW_TTL);
            }
            if self.udp_silence_flows.len() >= MAX_QUIC_FLOWS {
                return;
            }
        }
        let state = self
            .udp_silence_flows
            .entry(flow_key)
            .or_insert(UdpSilenceState {
                first_outbound_at: now,
                last_seen: now,
                last_reply_at: None,
                outbound_packets: 0,
                icmp_sent_count: 0,
                last_icmp_sent_at: None,
            });
        if now.saturating_sub(state.last_seen) >= QUIC_FLOW_TTL {
            *state = UdpSilenceState {
                first_outbound_at: now,
                last_seen: now,
                last_reply_at: None,
                outbound_packets: 0,
                icmp_sent_count: 0,
                last_icmp_sent_at: None,
            };
        }
        state.last_seen = now;
        state.outbound_packets = state.outbound_packets.saturating_add(1);

        let silent_since = state.last_reply_at.unwrap_or(state.first_outbound_at);
        let silent_for = now.saturating_sub(silent_since);
        let cooldown_elapsed = state
            .last_icmp_sent_at
            .is_none_or(|last| now.saturating_sub(last) >= cfg.cooldown);
        if silent_for < cfg.threshold
            || state.outbound_packets < cfg.min_outbound_packets
            || state.icmp_sent_count >= cfg.max_icmp_per_flow
            || !cooldown_elapsed
        {
            return;
        }
        let Some(icmp_bytes) = build_icmp_port_unreachable(&packet.bytes) else {
            return;
        };
        let icmp_addr = PacketAddr::new(PacketDirection::Inbound)
            .with_if_idx(packet.addr.if_idx)
            .with_sub_if_idx(packet.addr.sub_if_idx)
            .with_impostor(true);
        match self.deliver_parts(&icmp_bytes, &icmp_addr) {
            Ok(()) => {
                if let Some(state) = self.udp_silence_flows.get_mut(&flow_key) {
                    state.icmp_sent_count = state.icmp_sent_count.saturating_add(1);
                    state.last_icmp_sent_at = Some(now);
                }
                self.increment(METRIC_UDP_SILENCE_ICMP_SENT, 1);
            }
            Err(DeliveryError::Failed(_)) | Err(DeliveryError::Panicked) => {
                // Fail-open: never drop the original datagram when ICMP fails.
                self.increment_id(CounterId::SinkErrors, 1);
            }
        }
    }

    fn process_quic(
        &mut self,
        packet: PacketRecord,
        outcome: QuicOutcome,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment_id(CounterId::UdpCaptured, 1);
        if outcome.reassembled {
            self.increment_id(CounterId::UdpReassembled, 1);
        }
        let fakes = match outcome.kind {
            QuicKind::NotInitial => {
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
            QuicKind::NoSni => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment_id(CounterId::UdpNoSni, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
            QuicKind::NotAllowed => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment_id(CounterId::UdpNotAllowed, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
            QuicKind::FakeEmpty => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment_id(CounterId::UdpFakeEmpty, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
            QuicKind::Fakes(fakes) => {
                self.increment_id(CounterId::UdpInitial, 1);
                fakes
            }
            QuicKind::Drop => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment("pipeline.udp.rejected", 1);
                self.sink.discard(&packet);
                return Ok(PipelineStep::Dropped);
            }
            QuicKind::IcmpUnreachable => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment("pipeline.udp.rejected", 1);
                if let Some(icmp_bytes) = build_icmp_port_unreachable(&packet.bytes) {
                    let icmp_addr = PacketAddr::new(PacketDirection::Inbound)
                        .with_if_idx(packet.addr.if_idx)
                        .with_sub_if_idx(packet.addr.sub_if_idx)
                        .with_impostor(true);
                    if let Err(DeliveryError::Failed(_)) =
                        self.deliver_parts(&icmp_bytes, &icmp_addr)
                    {
                        self.increment_id(CounterId::SinkErrors, 1);
                    }
                }
                self.sink.discard(&packet);
                return Ok(PipelineStep::Dropped);
            }
            QuicKind::Faked => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
        };

        let delivery = self.deliver_udp_fakes(&fakes);
        match delivery {
            // Record `last_faked_pn` whenever at least one decoy packet reached
            // the sink (`All` or `Partial`) so retransmitting the same
            // Initial stays direct instead of emitting another decoy burst.
            UdpFakeDelivery::All | UdpFakeDelivery::Partial => {
                if let Some((key, pn)) = outcome.dedup {
                    if let Some(flow) = self.quic_flows.get_mut(&key) {
                        flow.last_faked_pn = Some(pn);
                    }
                }
            }
            // Zero decoy packets left the sink (the first send failed), so keep
            // `last_faked_pn` unset and allow a retransmission to retry.
            UdpFakeDelivery::None => {}
        }
        if !matches!(delivery, UdpFakeDelivery::All) {
            return self.forward(packet);
        }

        // Opt-in fragmentation replaces the whole Initial on the wire with two
        // IPv4 fragments so a stateless DPI never sees a complete QUIC header.
        let fragment_bytes = self
            .config
            .quic
            .as_ref()
            .map_or(0, |config| config.fragment_bytes);
        if fragment_bytes != 0 {
            let Some(pair) = fragment_udp_datagram(&packet.bytes, fragment_bytes as usize) else {
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            };
            let address = packet.addr;
            let plan = TransformPlan {
                original: packet,
                outputs: vec![
                    OutPacket {
                        bytes: pair.first,
                        kind: OutPacketKind::Rewritten,
                        address,
                        impostor: address.impostor,
                    },
                    OutPacket {
                        bytes: pair.second,
                        kind: OutPacketKind::Rewritten,
                        address,
                        impostor: address.impostor,
                    },
                ],
                fake_packets: Vec::new(),
                seq_delta: 0,
            };
            let result = self.inject(plan);
            match &result {
                Ok(PipelineStep::Injected(_)) => {
                    self.increment_id(CounterId::UdpTransformed, 1);
                    self.increment_id(CounterId::UdpFragmented, 1);
                }
                // inject fell back to the whole original after a fragment was
                // rejected; the original was still delivered exactly once.
                Ok(_) => self.increment_id(CounterId::UdpFailOpen, 1),
                // inject already counted the sink error; the first fragment may
                // be on the wire, so the original is not retried.
                Err(_) => {}
            }
            return result;
        }

        let result = self.forward(packet);
        if result.is_ok() {
            self.increment_id(CounterId::UdpTransformed, 1);
        }
        result
    }

    /// Sends the voice fake burst and then the original datagram.
    ///
    /// The captured packet is never modified. An empty burst or a sink error
    /// leaves the original as the only copy, so this branch is fail-open by
    /// construction: voice media is never dropped because a fake failed.
    fn process_voice(
        &mut self,
        packet: PacketRecord,
        fakes: Vec<OutPacket>,
        delay_ms: u16,
        udplen_increment: Option<usize>,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment_id(CounterId::UdpCaptured, 1);
        if fakes.is_empty() {
            self.increment_id(CounterId::UdpFailOpen, 1);
            return self.forward_voice_packet(packet, udplen_increment);
        }
        if !matches!(self.deliver_udp_fakes(&fakes), UdpFakeDelivery::All) {
            return self.forward_voice_packet(packet, udplen_increment);
        }
        if delay_ms > 0 {
            let clamped = delay_ms.min(voice_fake::VoiceFakeProfile::MAX_DELAY_MS);
            std::thread::sleep(Duration::from_millis(u64::from(clamped)));
        }
        self.forward_voice_packet(packet, udplen_increment)
    }

    fn forward_voice_packet(
        &mut self,
        packet: PacketRecord,
        udplen_increment: Option<usize>,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        if let Some(increment) = udplen_increment {
            if let Some(padded) = pad_udp_datagram(&packet.bytes, increment, DEFAULT_IPV4_MTU) {
                let padded_record = PacketRecord::new(padded, packet.addr);
                if self
                    .deliver_parts(&padded_record.bytes, &packet.addr)
                    .is_ok()
                {
                    self.increment_id(CounterId::UdpTransformed, 1);
                    return Ok(PipelineStep::Forwarded(padded_record));
                }
                self.increment_id(CounterId::SinkErrors, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
            }
        }
        self.forward(packet)
    }

    /// Sends a burst of UDP decoy packets, reporting whether all, some, or none reached the sink.
    fn deliver_udp_fakes(&mut self, fakes: &[OutPacket]) -> UdpFakeDelivery {
        let mut sent_any = false;
        for output in fakes {
            let address = output_address(output);
            match self.deliver_parts(&output.bytes, &address) {
                Ok(()) => {
                    self.increment_id(CounterId::UdpFakeSent, 1);
                    sent_any = true;
                }
                Err(DeliveryError::Failed(_)) => {
                    self.increment_id(CounterId::SinkErrors, 1);
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return if sent_any {
                        UdpFakeDelivery::Partial
                    } else {
                        UdpFakeDelivery::None
                    };
                }
                Err(DeliveryError::Panicked) => {
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return if sent_any {
                        UdpFakeDelivery::Partial
                    } else {
                        UdpFakeDelivery::None
                    };
                }
            }
        }
        if sent_any {
            UdpFakeDelivery::All
        } else {
            UdpFakeDelivery::None
        }
    }

    /// Inspects one datagram for a decryptable, allowlisted QUIC Initial.
    ///
    /// Fragments that do not yet yield an SNI are buffered per flow, version,
    /// and DCID, so the call mutates the bounded reassembly map. Deduplication
    /// state (`last_faked_pn`) is only returned as a marker here and committed
    /// by `process_quic` after at least one decoy packet reaches the sink. The
    /// captured datagram itself is never modified.
    fn quic_outcome(
        config: &crate::decision::QuicPipelineConfig,
        quic_flows: &mut HashMap<QuicFlowKey, QuicReassembly>,
        last_quic_full_prune: &mut Option<Duration>,
        view: &PacketView<'_>,
        payload: &[u8],
        now: Duration,
    ) -> QuicOutcome {
        if payload.len() < QUIC_INITIAL_MIN_DATAGRAM_LEN {
            return QuicOutcome::simple(QuicKind::NotInitial);
        }
        let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        if (version != QUIC_VERSION_1 && version != QUIC_VERSION_2)
            || !is_quic_initial_header(payload[0], version)
        {
            return QuicOutcome::simple(QuicKind::NotInitial);
        }
        let Ok(initial) = parse_quic_initial(payload) else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        if QuicReassembly::has_conflicting_repeats(&initial.crypto) {
            return QuicOutcome::simple(QuicKind::NoSni);
        }
        let Some(dcid) = QuicDcid::from_slice(&initial.dcid) else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        let key = QuicFlowKey {
            flow: view.flow_key(),
            version: initial.version,
            dcid,
        };
        if let Some(sni) = initial.sni.as_deref() {
            // A full reassembly map must not cost the fake: without an entry
            // the flow simply cannot deduplicate its retransmissions.
            if let Some(flow) = Self::quic_flow(quic_flows, last_quic_full_prune, key, now) {
                if flow.last_faked_pn == Some(initial.packet_number) {
                    return QuicOutcome::simple(QuicKind::Faked);
                }
                if initial
                    .crypto
                    .iter()
                    .any(|fragment| flow.conflicts_with(fragment))
                {
                    return QuicOutcome::simple(QuicKind::NoSni);
                }
            }
            let mut outcome = Self::quic_decision(config, view, sni);
            if matches!(outcome.kind, QuicKind::Fakes(_)) {
                outcome.dedup = Some((key, initial.packet_number));
            }
            return outcome;
        }
        // Chrome splits its ClientHello over several Initials, so the SNI is
        // often in a fragment that does not start at offset zero. Buffer the
        // fragments per flow and retry the name on every datagram.
        let Some(entry) = Self::quic_flow(quic_flows, last_quic_full_prune, key, now) else {
            return QuicOutcome::simple(QuicKind::NoSni);
        };
        // A conflicting repeat cannot use an SNI from previously accepted bytes.
        if initial
            .crypto
            .iter()
            .any(|fragment| entry.conflicts_with(fragment))
        {
            return QuicOutcome::simple(QuicKind::NoSni);
        }
        for fragment in &initial.crypto {
            entry.insert(fragment);
        }
        // A repeated packet number is the same Initial retransmitted: the
        // burst already went out for it. A fresh number means a new handshake
        // attempt, which gets its own burst.
        if entry.last_faked_pn == Some(initial.packet_number) {
            return QuicOutcome::simple(QuicKind::Faked);
        }
        let prefix = entry.prefix();
        let Some(sni) = extract_sni_from_partial_handshake(&prefix) else {
            return QuicOutcome::simple(QuicKind::NoSni);
        };
        let mut outcome = Self::quic_decision(config, view, sni);
        // The name came from more than one datagram, whatever the allowlist
        // or the fake builder decide next.
        outcome.reassembled = true;
        if matches!(outcome.kind, QuicKind::Fakes(_)) {
            outcome.dedup = Some((key, initial.packet_number));
        }
        outcome
    }

    /// Returns the bounded reassembly entry for a flow, pruning expired ones
    /// at most once per `QUIC_FULL_PRUNE_INTERVAL` when at capacity.
    ///
    /// Returns `None` when the map is full of live flows or when the full-prune
    /// interval has not elapsed since the last full sweep. The reassembly branch
    /// then forwards the datagram without a fake; the direct-SNI branch still
    /// sends its own, because without an entry it has nothing to deduplicate
    /// against. Both are fail-open: the original is always delivered.
    fn quic_flow<'a>(
        quic_flows: &'a mut HashMap<QuicFlowKey, QuicReassembly>,
        last_full_prune: &mut Option<Duration>,
        key: QuicFlowKey,
        now: Duration,
    ) -> Option<&'a mut QuicReassembly> {
        if !quic_flows.contains_key(&key) && quic_flows.len() >= MAX_QUIC_FLOWS {
            if last_full_prune
                .is_some_and(|last| now.saturating_sub(last) < QUIC_FULL_PRUNE_INTERVAL)
            {
                return None;
            }
            *last_full_prune = Some(now);
            let ttl = QUIC_FLOW_TTL;
            quic_flows.retain(|_, flow| now.saturating_sub(flow.last_seen) < ttl);
            if quic_flows.len() >= MAX_QUIC_FLOWS {
                return None;
            }
        }
        let entry = quic_flows
            .entry(key)
            .or_insert_with(|| QuicReassembly::new(now));
        let idle = now.saturating_sub(entry.last_seen);
        if idle >= QUIC_FLOW_TTL {
            *entry = QuicReassembly::new(now);
        } else if idle >= QUIC_FRAGMENT_TTL {
            // The handshake attempt is stale, but the flow still remembers the
            // packet number it faked last, so a delayed retransmission cannot
            // repeat the burst while a new attempt earns its own.
            entry.fragments.clear();
            entry.bytes = 0;
        }
        entry.last_seen = now;
        Some(entry)
    }

    /// Maps an allowlisted SNI to fake datagrams or to the reason it has none.
    fn quic_decision(
        config: &crate::decision::QuicPipelineConfig,
        view: &PacketView<'_>,
        sni: &str,
    ) -> QuicOutcome {
        let Ok(domain) = DomainName::parse(sni) else {
            return QuicOutcome::simple(QuicKind::NoSni);
        };
        if config.allowlist.candidates_for(&domain).is_none() {
            return QuicOutcome::simple(QuicKind::NotAllowed);
        }
        let effective_action = config
            .allowlist
            .quic_action_for(&domain)
            .unwrap_or(config.action);
        match effective_action {
            crate::decision::QuicAction::Drop => return QuicOutcome::simple(QuicKind::Drop),
            crate::decision::QuicAction::IcmpUnreachable => {
                return QuicOutcome::simple(QuicKind::IcmpUnreachable);
            }
            crate::decision::QuicAction::Fake => {}
        }
        let Some(fake) = config.fake.as_ref() else {
            return QuicOutcome::simple(QuicKind::FakeEmpty);
        };
        let fakes = quic_fake::fake_initial(view, fake);
        if fakes.is_empty() {
            return QuicOutcome::simple(QuicKind::FakeEmpty);
        }
        QuicOutcome::simple(QuicKind::Fakes(fakes))
    }

    /// Наблюдает только TLS-поток, который может быть собран из фрагментов.
    ///
    /// Неизвестный порядок запоминается как небезопасный даже до появления
    /// первого сегмента: классификатор умеет ждать перестановку, но мутировать
    /// такой handshake после пересборки уже нельзя.
    fn observe_segmented_client_hello(
        &mut self,
        key: &FlowKey,
        seq: u32,
        payload: &[u8],
        flags: u8,
        now: Duration,
        segment: &SegmentOutcome,
    ) {
        if key.dst_port != TLS_PORT || payload.is_empty() {
            return;
        }
        let Some(entry) = self.flows.lookup(key, now) else {
            return;
        };
        let Some(origin) = entry.origin() else {
            return;
        };
        let flow_first_seen = entry.first_seen();
        let offset = seq.wrapping_sub(origin);
        let classified = entry.is_classified();
        let pending = entry.has_pending_handshake();

        if self
            .segmented_client_hellos
            .get(key)
            .is_some_and(|state| state.origin != origin || state.flow_first_seen != flow_first_seen)
        {
            self.abandon_segmented_client_hello(key);
        }
        if let Some(state) = self.segmented_client_hellos.get_mut(key) {
            state.observe(None, seq, payload, flags, now);
            return;
        }
        if classified {
            return;
        }
        // Control-сегмент не может стать частью удержанного ClientHello: не
        // создаём для него tracked-запись, иначе она до flow TTL занимает слот
        // и считается abandoned, хотя удержания не было.
        if flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0 {
            return;
        }

        let should_track = if offset == 0 {
            matches!(segment, SegmentOutcome::Incomplete)
        } else {
            !pending
        };
        if !should_track {
            return;
        }
        if self.segmented_client_hellos.len() >= self.config.flow_capacity {
            self.prune_segmented_client_hellos(now);
            if self.segmented_client_hellos.len() >= self.config.flow_capacity {
                return;
            }
        }

        let mut state = SegmentedClientHello::new(origin, flow_first_seen, now);
        state.observe(None, seq, payload, flags, now);
        self.segmented_client_hellos.insert(*key, state);
    }

    /// Запоминает MSS из входящего SYN-ACK, не создавая запись потока.
    ///
    /// Вызывается только после фактической reinject: входящий пакет остаётся
    /// direct-наблюдением, и метод меняет лишь уже отслеживаемую запись.
    /// Неизвестный поток не создаёт ни записи, ни pin'а.
    fn observe_inbound_mss(&mut self, flow: &FlowKey, mss: u16, now: Duration) {
        if let Some(entry) = self.flows.entry_mut(flow, now) {
            entry.observe_server_mss(Some(mss));
        }
    }

    /// Сбрасывает состояние пятикортежа при новом SYN.
    ///
    /// Сбрасываются: запись flow с другим origin, sticky-direct с другим
    /// origin и pin старше flow_ttl. Просроченный pin удаляется даже если
    /// запись flow уже истекла: иначе новый SYN попал бы в pin-ветку, вечно
    /// освежал её и соединение осталось бы direct. Ретрансмиссия SYN с тем же
    /// ISN и свежим pin состояние сохраняет.
    fn reset_reused_flow(&mut self, key: &FlowKey, origin: u32, now: Duration) {
        let flow_reused = self
            .flows
            .lookup(key, now)
            .and_then(FlowEntry::origin)
            .is_some_and(|live| live != origin);
        let sticky_reused = self
            .direct_flows
            .get(key)
            .is_some_and(|sticky| sticky.origin != Some(origin));
        let stale_pin = self
            .pending_handshakes
            .get(key)
            .is_some_and(|pending| pending.is_stale(now, self.config.flow_ttl));
        if !flow_reused && !sticky_reused && !stale_pin {
            return;
        }

        self.traffic.on_flow_reused(*key);
        self.abandon_segmented_client_hello(key);
        self.complete_flow(key);
        self.pending_handshakes.remove(key);
        self.flows.remove(key);
        self.direct_flows.remove(key);
        self.increment(METRIC_FLOW_REUSE, 1);
    }

    /// Проверяет, можно ли отправить сегмент уже решённого потока direct.
    ///
    /// Счётчик осмотра растёт только при ненулевом `max_data_packets`: ноль
    /// сохраняет прежнее поведение и не трогает таблицу потоков. Быстрый путь
    /// запрещён для SYN и сегментов без payload: управление соединением и
    /// первый ClientHello/HTTP head обязаны пройти обычную обработку.
    ///
    /// Поток допускается на быстрый путь только когда решение уже принято
    /// (известная классификация или sticky-direct) и не осталось работы по
    /// наблюдению: незавершённая пересборка ClientHello и ожидаемое
    /// TLS-свидетельство ServerHello/RST требуют прежней ветки. HTTP-pin
    /// ничего не наблюдает (`observes == false`), поэтому он быстрый путь не
    /// блокирует, но его last_seen освежается как в обычной ветке. Любое
    /// недостающее состояние оставляет пакет на обычном пути: лимит никогда
    /// не отменяет fail-open и не меняет байты.
    fn cutoff_allows_fast_direct(
        &mut self,
        key: &FlowKey,
        flags: u8,
        payload_len: usize,
        now: Duration,
    ) -> bool {
        let limit = self.config.max_data_packets;
        if limit == 0
            || payload_len == 0
            || flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0
        {
            return false;
        }
        let Some(entry) = self.flows.get_or_create(*key, now) else {
            return false;
        };
        let counted = entry.observe_data_packet(payload_len);
        if counted <= limit {
            return false;
        }
        let classified = entry.is_classified();
        let has_pending_handshake = entry.has_pending_handshake();
        self.cutoff_flow_ready(key, classified, has_pending_handshake, now)
    }

    /// Проверяет быстрый путь для входящего сегмента уже решённого потока,
    /// когда вердикт уже закрыт (или поток без открытого свидетельства).
    fn inbound_cutoff_allows_fast_direct(
        &mut self,
        key: &FlowKey,
        src_port: u16,
        flags: u8,
        payload_len: usize,
        now: Duration,
    ) -> bool {
        let limit = self.config.max_data_packets;
        if limit == 0
            || payload_len == 0
            || flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0
            || !matches!(src_port, HTTP_PORT | TLS_PORT)
        {
            return false;
        }
        let Some((classified, has_pending_handshake, data_packets)) =
            self.flows.lookup(key, now).map(|entry| {
                (
                    entry.is_classified(),
                    entry.has_pending_handshake(),
                    entry.data_packets(),
                )
            })
        else {
            return false;
        };
        if data_packets <= limit || !self.verdicts.is_verdict_closed(key) {
            return false;
        }
        self.cutoff_flow_ready(key, classified, has_pending_handshake, now)
    }

    fn cutoff_flow_ready(
        &mut self,
        key: &FlowKey,
        classified: bool,
        has_pending_handshake: bool,
        now: Duration,
    ) -> bool {
        if has_pending_handshake || (self.has_held_flows() && self.flow_is_holding(key)) {
            return false;
        }
        let settled = classified
            || self
                .direct_flows
                .get(key)
                .is_some_and(|sticky| sticky.until > now);
        if !settled {
            return false;
        }
        match self.pending_handshakes.get_mut(key) {
            None => true,
            Some(pending) if pending.observes => false,
            Some(pending) => {
                // HTTP-pin ничего не наблюдает, но его liveness остаётся
                // частью прежней бухгалтерии: освежаем last_seen, чтобы TTL
                // не истекал раньше, чем поток закончит передачу.
                pending.last_seen = now;
                true
            }
        }
    }

    /// Отправляет direct после паники policy/transform или недоступного
    /// преобразования пересобранного handshake.
    ///
    /// Причина и счётчики пишутся после фактической доставки: неудачный
    /// fallback виден в METRIC_FAIL_OPEN_FAILED, а не как успешный fail-open.
    fn fail_open_direct(
        &mut self,
        key: &FlowKey,
        domain: &DomainName,
        strategy: Option<&StrategyId>,
        reason: &'static str,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        let held = self.flow_is_holding(key);
        let now = self.clock_now();
        let origin = now.and_then(|now| self.flows.lookup(key, now).and_then(FlowEntry::origin));
        if held {
            // Удержанные пакеты уходят как fail-open флаш; complete_flow ниже
            // уже не найдёт удержания.
            self.flush_held_flow_fail_open(key, reason);
        }
        self.complete_flow(key);
        self.pending_handshakes.remove(key);
        if held {
            // Текущий пакет уже в удержании: он уйдёт из FIFO вместе с
            // остальными, отдельная пересылка продублировала бы байты.
            if let Some(now) = now {
                self.mark_direct(*key, origin, now);
            }
            self.count_fail_open_attempt(reason);
            self.record_decision(key, domain, strategy, reason);
            return Ok(PipelineStep::Held);
        }
        let result = self.forward(packet);
        let delivered = result.is_ok();
        self.count_fail_open(reason, delivered);
        self.record_decision(key, domain, strategy, reason);
        result
    }

    /// Считает fail-open только для причин, которые действительно им являются.
    fn count_fail_open(&self, reason: &str, delivered: bool) {
        if self.count_fail_open_attempt(reason) {
            self.count_fail_open_delivery(delivered);
        }
    }

    /// Считает попытку fail-open; возвращает false для не-fail-open причин.
    ///
    /// Попытка фиксируется сразу, а исход доставки — отдельно, когда FIFO
    /// действительно отдала fallback-пакеты в sink.
    fn count_fail_open_attempt(&self, reason: &str) -> bool {
        let subtype = match reason {
            REASON_TRANSFORM_FAIL_OPEN => METRIC_FAIL_OPEN_TRANSFORM,
            REASON_TRANSFORM_SINK_ERROR => METRIC_FAIL_OPEN_SINK,
            REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED
            | REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED_PREFIX => METRIC_FAIL_OPEN_REASSEMBLED,
            REASON_POLICY_PANIC => METRIC_FAIL_OPEN_POLICY_PANIC,
            REASON_POLICY_KEY_MISMATCH => METRIC_FAIL_OPEN_POLICY_KEY_MISMATCH,
            REASON_TRANSFORM_PANIC => METRIC_FAIL_OPEN_TRANSFORM_PANIC,
            REASON_TRANSFORM_SEGMENTATION => METRIC_FAIL_OPEN_SEGMENTATION,
            _ => return false,
        };
        self.increment(METRIC_FAIL_OPEN, 1);
        self.increment(subtype, 1);
        true
    }

    /// Учитывает фактический исход доставки fallback-оригинала.
    fn count_fail_open_delivery(&self, delivered: bool) {
        if delivered {
            // Typed delivered-only counter: adapter.fail_open растёт, только
            // когда оригинал действительно ушёл в сеть. Попытки остаются в
            // pipeline.fail_open, а недоставленные — в pipeline.fail_open.failed.
            self.increment(ADAPTER_FAIL_OPEN_METRIC, 1);
        } else {
            self.increment_id(CounterId::FailOpenFailed, 1);
        }
    }

    fn increment(&self, metric: &str, delta: u64) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.metrics.increment(metric, delta)));
    }

    /// Публикует вердикт P2 в его счётчик `detect.*` и уведомляет controller.
    ///
    /// Уведомление получает только стратегический негатив: TlsFailing,
    /// InjectedReset, Throttled и DpiRedirect. Healthy бан не создаёт,
    /// а Intercepted — свойство IP, которое стратегию не банит.
    fn count_verdict(&mut self, flow: &FlowKey, verdict: Option<Verdict>, now: Duration) {
        let Some(verdict) = verdict else {
            return;
        };
        match verdict {
            Verdict::Healthy => self.increment("detect.healthy", 1),
            Verdict::TlsFailing => self.increment("detect.tls_failing", 1),
            Verdict::InjectedReset => self.increment("detect.injected_reset", 1),
            Verdict::Throttled => self.increment("detect.throttled", 1),
            Verdict::Intercepted => self.increment("detect.intercepted", 1),
            Verdict::DpiRedirect => self.increment("detect.dpi_redirect", 1),
        }
        if matches!(
            verdict,
            Verdict::TlsFailing
                | Verdict::InjectedReset
                | Verdict::Throttled
                | Verdict::DpiRedirect
        ) {
            self.note_verdict_ban(flow, verdict, now);
        }
    }

    /// Передаёт controller IP-вердикты адреса перед решением.
    ///
    /// TcpFailing и Intercepted глушат смену на всём адресе, поэтому решение
    /// обязано их видеть. Вызов редкий: один раз на новое решение.
    fn note_ip_verdicts(&mut self, ip: std::net::Ipv4Addr, now: Duration) {
        let tcp_failing = self.verdicts.tcp_failing(ip, now);
        let intercepted = self.verdicts.intercepted(ip, now);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller
                .note_ip_state(ip, tcp_failing, intercepted, now);
        }));
    }

    /// Уведомляет controller о бане стратегии из защёлкнутого вердикта.
    ///
    /// Идентичность бана читается из P2-состояния только на редком пути
    /// вердикта. Паника controller'а не разворачивает pipeline: уведомление
    /// диагностическое и не меняет доставку пакета.
    fn note_verdict_ban(&mut self, flow: &FlowKey, kind: Verdict, now: Duration) {
        let Some(ban) = self.verdicts.ban_for(flow) else {
            return;
        };
        let until = now.saturating_add(DEFAULT_VERDICT_TTL);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller
                .note_verdict_ban(&ban.rule, ban.ip, &ban.strategy, kind, until);
        }));
    }

    fn goodput_entry_mut(&mut self, flow: FlowKey, now: Duration) -> Option<&mut GoodputEntry> {
        let capacity = self.config.flow_capacity.min(MAX_GOODPUT_FLOWS);
        if capacity == 0 {
            return None;
        }
        if !self.goodput_flows.contains_key(&flow) && self.goodput_flows.len() >= capacity {
            let should_prune = self
                .last_goodput_prune
                .is_none_or(|last| now.saturating_sub(last) >= self.config.flow_ttl);
            if should_prune {
                self.last_goodput_prune = Some(now);
                let ttl = self.config.flow_ttl;
                self.goodput_flows
                    .retain(|_, entry| now.saturating_sub(entry.last_seen) < ttl);
            }
            if self.goodput_flows.len() >= capacity {
                return None;
            }
        }
        let entry = self
            .goodput_flows
            .entry(flow)
            .or_insert_with(|| GoodputEntry {
                judge: GoodputJudge::new(GoodputTransport::Tcp, now),
                last_seen: now,
                rule: None,
            });
        entry.last_seen = now;
        if entry.rule.is_none() {
            entry.rule = self.verdicts.rule_for(&flow);
        }
        Some(entry)
    }

    fn record_goodput_client(&mut self, flow: FlowKey, bytes: u64, now: Duration) {
        if let Some(entry) = self.goodput_entry_mut(flow, now) {
            entry.judge.add_bytes(0, bytes);
        }
    }

    fn record_goodput_server(&mut self, flow: FlowKey, bytes: u64, now: Duration) {
        let Some(entry) = self.goodput_entry_mut(flow, now) else {
            return;
        };
        entry.judge.add_bytes(bytes, 0);
        let outcome = entry.judge.evaluate(now, None);
        if let GoodputOutcome::OwnCollapse { current_bps, .. } = outcome {
            let rule = entry.rule.clone();
            if let Some(rule) = rule.or_else(|| self.verdicts.rule_for(&flow)) {
                let auto_switch = catch_unwind(AssertUnwindSafe(|| self.controller.auto_switch()))
                    .unwrap_or(false);
                if auto_switch {
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        self.controller
                            .handle_goodput_collapse(&rule, current_bps, now)
                    }));
                }
            }
        }
    }

    /// Проводит FIN/RST клиента через вердикты P2.
    ///
    /// `abort_counted` означает, что detect.client_abort уже вырос из
    /// наблюдения ClientAbort: вручную он не повторяется.
    fn observe_close_verdicts(
        &mut self,
        flow: FlowKey,
        flags: u8,
        abort_counted: bool,
        now: Duration,
    ) {
        if flags & TCP_FLAG_RST != 0 {
            // RST клиента сбрасывает свидетельство независимо от TTL;
            // rst_origin относится только к входящим RST.
            self.verdicts.on_abort(flow);
            if self.pending_handshakes.remove(&flow).is_some() {
                self.complete_flow(&flow);
            }
            if !abort_counted {
                self.increment("detect.client_abort", 1);
            }
            return;
        }
        if !self.verdicts.has_evidence(&flow) {
            // FIN без свидетельства (SYN не наблюдался или слот вытеснен) —
            // это всё равно клиентский abort, но только для потока, у
            // которого был ожидающий handshake. Иначе с сокращённым таймаутом
            // он дозрел бы до Timeout и записал ложный отказ breaker'а;
            // обычный HTTP-FIN сюда не попадает.
            // Клиентский abort уже посчитан наблюдением ClientAbort, если
            // pin был наблюдаемым; здесь важно только снять pending, чтобы он
            // не дозрел до Timeout.
            if self.pending_handshakes.remove(&flow).is_some() {
                self.complete_flow(&flow);
            }
            return;
        }
        if self.verdicts.has_server_hello(&flow) {
            let verdict = self.verdicts.on_fin(flow, now);
            self.count_verdict(&flow, verdict, now);
        } else {
            // FIN до ServerHello (проигравшая попытка): pin снимается без
            // исхода, свидетельство удаляется.
            self.verdicts.on_abort(flow);
            if self.pending_handshakes.remove(&flow).is_some() {
                self.complete_flow(&flow);
            }
            if !abort_counted {
                self.increment("detect.client_abort", 1);
            }
        }
    }

    /// Записывает пассивное наблюдение в ledger и счётчики `detect.*`.
    ///
    /// Паника ledger'а не влияет на обработку пакета: сбой наблюдения не
    /// является сбоем доставки. Байты приложения считаются только per endpoint
    /// в ledger, поэтому глобальный счётчик для них не растёт.
    fn observe_health(&mut self, observation: TcpObservation, now: Duration) {
        if let Some(name) = observation.counter_name() {
            self.increment(name, observation.counter_delta());
        }
        let _ = catch_unwind(AssertUnwindSafe(move || {
            self.health.observe(observation, now);
        }));
    }

    fn is_override_flow(&self, flow: &FlowKey) -> bool {
        catch_unwind(AssertUnwindSafe(|| self.controller.is_override_flow(flow))).unwrap_or(false)
    }

    /// Горячий путь: счётчик по идентификатору, без поиска по строке.
    ///
    /// Политика catch_unwind та же, что у [`Self::increment`]: паника sink'а
    /// метрик не должна разворачивать обработку пакета.
    fn increment_id(&self, id: CounterId, delta: u64) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.metrics.increment_id(id, delta)));
    }

    fn observe(&self, metric: &str, value: Duration) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.metrics.observe(metric, value)));
    }

    fn mark_direct(&mut self, key: FlowKey, origin: Option<u32>, now: Duration) {
        // B1/B13: любой переход сначала выталкивает удержание в FIFO, затем
        // поток становится Direct до конца рукопожатия.
        self.flush_held_flow(&key);
        self.take_segmented(&key);
        // Zero means "do not track flows" (see PipelineConfig::sanitized).
        // Inserting anyway would grow the map without ever evicting.
        if self.config.flow_capacity == 0 {
            return;
        }
        if !self.direct_flows.contains_key(&key)
            && self.direct_flows.len() >= self.config.flow_capacity
        {
            if let Some((oldest, _)) = self
                .direct_flows
                .iter()
                .min_by_key(|(_, sticky)| sticky.until)
            {
                let oldest = *oldest;
                self.direct_flows.remove(&oldest);
            }
        }
        self.direct_flows.insert(
            key,
            DirectFlow {
                until: now.saturating_add(self.config.flow_ttl),
                origin,
            },
        );
    }

    /// Отправляет пакет в sink, превращая панику в ошибку доставки.
    fn deliver(&mut self, packet: &PacketRecord) -> Result<(), DeliveryError<Sink::Error>> {
        match catch_unwind(AssertUnwindSafe(|| self.sink.send(packet))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DeliveryError::Failed(error)),
            Err(_) => {
                self.increment_id(CounterId::SinkPanics, 1);
                Err(DeliveryError::Panicked)
            }
        }
    }

    /// Отправляет заимствованный output сразу, без копии в `PacketRecord`.
    ///
    /// Паника и ошибка обрабатываются так же, как в `deliver`: immediate-inject
    /// остаётся fail-open и не меняет счётчики.
    fn deliver_parts(
        &mut self,
        bytes: &[u8],
        address: &PacketAddr,
    ) -> Result<(), DeliveryError<Sink::Error>> {
        match catch_unwind(AssertUnwindSafe(|| self.sink.send_parts(bytes, address))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DeliveryError::Failed(error)),
            Err(_) => {
                self.increment_id(CounterId::SinkPanics, 1);
                Err(DeliveryError::Panicked)
            }
        }
    }

    /// Отправляет оригинал после отказа преобразования.
    fn forward_after_failure(
        &mut self,
        original: PacketRecord,
        delivery: SinkDelivery,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        match self.deliver(&original) {
            Ok(()) => {
                self.increment_id(CounterId::Direct, 1);
                Ok(PipelineStep::Forwarded(original))
            }
            Err(DeliveryError::Failed(error)) => {
                self.increment_id(CounterId::SinkErrors, 1);
                Err(PipelineError::Sink { error, delivery })
            }
            Err(DeliveryError::Panicked) => Err(PipelineError::SinkPanic { delivery }),
        }
    }

    /// Отправляет оригинал один раз.
    ///
    /// Возвращённая ошибка не доказывает, что sink не принял пакет: повторная
    /// отправка могла бы дублировать уже ушедший оригинал, поэтому pipeline
    /// сообщает ошибку вызывающей стороне и не пересылает пакет повторно.
    fn forward(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        match self.deliver(&packet) {
            Ok(()) => {
                self.increment_id(CounterId::Direct, 1);
                Ok(PipelineStep::Forwarded(packet))
            }
            Err(DeliveryError::Failed(error)) => {
                self.increment_id(CounterId::SinkErrors, 1);
                Err(PipelineError::Sink {
                    error,
                    delivery: SinkDelivery::None,
                })
            }
            Err(DeliveryError::Panicked) => Err(PipelineError::SinkPanic {
                delivery: SinkDelivery::None,
            }),
        }
    }

    fn inject(
        &mut self,
        plan: TransformPlan,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        if plan.outputs.is_empty() {
            return self.forward(plan.original);
        }

        for output in &plan.fake_packets {
            let address = output_address(output);
            match self.deliver_parts(&output.bytes, &address) {
                Ok(()) => {}
                Err(DeliveryError::Failed(_)) => {
                    self.increment_id(CounterId::SinkErrors, 1);
                    return self.forward_after_failure(plan.original, SinkDelivery::None);
                }
                Err(DeliveryError::Panicked) => {
                    return self.forward_after_failure(plan.original, SinkDelivery::None);
                }
            }
        }

        for (index, output) in plan.outputs.iter().enumerate() {
            let packet = packet_from_output(output);
            match self.deliver(&packet) {
                Ok(()) => {}
                Err(DeliveryError::Failed(error)) => {
                    self.increment_id(CounterId::SinkErrors, 1);
                    if index == 0 {
                        return self.forward_after_failure(plan.original, SinkDelivery::None);
                    }
                    return Err(PipelineError::Sink {
                        error,
                        delivery: SinkDelivery::Partial(index),
                    });
                }
                Err(DeliveryError::Panicked) => {
                    if index == 0 {
                        return self.forward_after_failure(plan.original, SinkDelivery::None);
                    }
                    return Err(PipelineError::SinkPanic {
                        delivery: SinkDelivery::Partial(index),
                    });
                }
            }
        }

        self.increment_id(CounterId::Injected, 1);
        Ok(PipelineStep::Injected(plan))
    }

    fn record_decision(
        &self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: Option<&StrategyId>,
        reason: &str,
    ) {
        // Паника wall clock уже учтена в pipeline.clock_errors через общий
        // helper. 0 здесь — явная метка неизвестного времени, а не «сейчас».
        let timestamp_ms = self.clock_wall_ms().unwrap_or_default();
        let mut event = AuditEvent::new(timestamp_ms, AuditCategory::Decision)
            .with_flow(*flow)
            .with_domain(domain.clone())
            .with_reason(reason);
        if let Some(strategy) = strategy {
            event = event.with_strategy(strategy.clone());
        }
        let _ = catch_unwind(AssertUnwindSafe(|| self.controller.observe(&event)));
    }
}

mod helpers;
use helpers::{
    held_fake_packets, held_release_plan, held_split_parameters, held_synthetic_plan,
    inbound_evidence, is_client_certificate_alert, is_tls_alert, looks_like_server_hello,
    output_address, packet_from_output, server_hello_record_total, split_final_tcp_fragment,
};

/// Безопасная политика по умолчанию: весь трафик идёт direct.
pub struct DirectController;

impl Controller for DirectController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn is_override_flow(&self, _flow: &FlowKey) -> bool {
        false
    }
}

/// Returns `true` when an HTTP 302/307 `Location` is a cross-host redirect
/// relative to `flow_host` or targets a host matching a known ISP block-page
/// marker. Relative paths and same-host redirects always return `false`.
/// Never allocates or panics.
fn is_dpi_redirect_location(location: &str, flow_host: Option<&str>) -> bool {
    const STUB_MARKERS: &[&str] = &[
        "block",
        "stub",
        "forbidden",
        "rkn",
        "eais",
        "restrict",
        "lawfilter",
        "warning",
        "deny",
    ];
    let Some(redirect_host) = extract_redirect_host(location) else {
        return false;
    };
    if let Some(expected) = flow_host {
        if let Some(apex) = expected.strip_prefix("group.") {
            if redirect_host.eq_ignore_ascii_case(apex)
                || (redirect_host.len() > apex.len()
                    && redirect_host.as_bytes()[redirect_host.len() - apex.len() - 1] == b'.'
                    && redirect_host[redirect_host.len() - apex.len()..].eq_ignore_ascii_case(apex))
            {
                return false;
            }
            return STUB_MARKERS
                .iter()
                .any(|marker| contains_ascii_ignore_case(redirect_host, marker));
        }
        return !redirect_host.eq_ignore_ascii_case(expected);
    }
    STUB_MARKERS
        .iter()
        .any(|marker| contains_ascii_ignore_case(redirect_host, marker))
}

fn extract_redirect_host(location: &str) -> Option<&str> {
    let rest = if location.len() >= 7 && location[..7].eq_ignore_ascii_case("http://") {
        &location[7..]
    } else if location.len() >= 8 && location[..8].eq_ignore_ascii_case("https://") {
        &location[8..]
    } else {
        location.strip_prefix("//")?
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket.find(']')?;
        &after_bracket[..end]
    } else {
        let host_part = authority.rsplit('@').next().unwrap_or(authority);
        host_part.split(':').next().unwrap_or(host_part)
    };
    (!host.is_empty()).then_some(host)
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

#[cfg(test)]
mod p3_wire_tests {
    use super::*;
    use crate::resolver::InMemoryResolver;
    use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
    use adpi_model::{DomainName, PacketAddr, Protocol};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct TrackingController {
        auto_switch: bool,
        collapses: Arc<Mutex<Vec<(RuleKey, u64)>>>,
    }

    impl Controller for TrackingController {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Direct
        }

        fn observe(&self, _event: &AuditEvent) {}

        fn is_override_flow(&self, _flow: &FlowKey) -> bool {
            false
        }

        fn auto_switch(&self) -> bool {
            self.auto_switch
        }

        fn handle_goodput_collapse(
            &mut self,
            rule: &RuleKey,
            current_bps: u64,
            _now: Duration,
        ) -> Option<StrategyId> {
            self.collapses
                .lock()
                .expect("collapses lock")
                .push((rule.clone(), current_bps));
            None
        }
    }

    fn inbound_http_packet(client_port: u16, payload: &[u8]) -> PacketRecord {
        let packet =
            super::tests::generate::tcp_packet(HTTP_PORT, 10, TCP_FLAG_ACK | TCP_FLAG_PSH, payload);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&HTTP_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    #[test]
    fn http_redirect_location_checks_cross_host_and_stub_markers() {
        assert!(is_dpi_redirect_location(
            "http://block.isp.local/deny",
            None
        ));
        assert!(is_dpi_redirect_location("//block.isp.local/deny", None));
        assert!(is_dpi_redirect_location(
            "https://other.example/path",
            Some("target.example")
        ));
        assert!(is_dpi_redirect_location(
            "//other.example/path",
            Some("target.example")
        ));
        assert!(!is_dpi_redirect_location(
            "https://target.example/warning",
            Some("target.example")
        ));
        assert!(!is_dpi_redirect_location(
            "https://rtc.discord.media/warning",
            Some("group.discord.media")
        ));
        assert!(!is_dpi_redirect_location(
            "https://other.example/path",
            Some("group.discord.media")
        ));
        assert!(is_dpi_redirect_location(
            "http://block.isp.local/deny",
            Some("group.discord.media")
        ));
        assert!(!is_dpi_redirect_location(
            "/login?next=/block",
            Some("target.example")
        ));
        assert!(!is_dpi_redirect_location("/login?next=/block", None));
    }

    #[test]
    fn inbound_http_302_and_307_increment_dpi_redirect_counter() {
        let r302 = inbound_http_packet(
            51_000,
            b"HTTP/1.1 302 Found\r\nLocation: http://block.isp.local/\r\n\r\n",
        );
        let r307 = inbound_http_packet(
            51_001,
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://stub.isp/warn\r\n\r\n",
        );
        let ok = inbound_http_packet(51_002, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(vec![r302, r307, ok]),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::default(),
        );
        assert!(matches!(
            pipeline.run_next(),
            Ok(PipelineStep::Forwarded(_))
        ));
        assert!(matches!(
            pipeline.run_next(),
            Ok(PipelineStep::Forwarded(_))
        ));
        assert!(matches!(
            pipeline.run_next(),
            Ok(PipelineStep::Forwarded(_))
        ));
        assert_eq!(metrics.counter("detect.dpi_redirect"), 2);
    }

    #[test]
    fn goodput_collapse_calls_controller_only_when_auto_switch_enabled() {
        for auto_switch in [false, true] {
            let flow = FlowKey::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                52_000,
                443,
                Protocol::Tcp,
            );
            let rule = RuleKey::domain(DomainName::parse("video.example").expect("domain"));
            let collapses = Arc::new(Mutex::new(Vec::new()));
            let controller = TrackingController {
                auto_switch,
                collapses: Arc::clone(&collapses),
            };
            let mut pipeline = Pipeline::new(
                PipelineConfig::default(),
                FakePacketSource::new(Vec::new()),
                FakePacketSink::new(),
                FakeClock::new(),
                FakeMetrics::new(),
                InMemoryResolver::default(),
            )
            .with_controller(controller);
            pipeline.goodput_flows.insert(
                flow,
                GoodputEntry {
                    judge: GoodputJudge::new(GoodputTransport::Tcp, Duration::ZERO),
                    last_seen: Duration::ZERO,
                    rule: Some(rule.clone()),
                },
            );
            // Window 1: strong peak (> 600 KB/s over 3s window).
            pipeline.record_goodput_client(flow, 1_000, Duration::from_secs(1));
            pipeline.record_goodput_server(flow, 2_000_000, Duration::from_secs(3));
            // Window 2: collapse (< 25% of peak and < 100 KB/s) with client active.
            pipeline.record_goodput_client(flow, 1_000, Duration::from_secs(4));
            pipeline.record_goodput_server(flow, 5_000, Duration::from_secs(6));

            let recorded = collapses.lock().expect("collapses lock");
            if auto_switch {
                assert_eq!(recorded.len(), 1);
                assert_eq!(recorded[0].0, rule);
            } else {
                assert!(recorded.is_empty());
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod prune_tests {
    use super::*;
    use crate::resolver::InMemoryResolver;
    use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
    use adpi_model::Protocol;
    use std::net::Ipv4Addr;

    fn test_flow(port: u16, protocol: Protocol) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            port,
            TLS_PORT,
            protocol,
        )
    }

    #[test]
    fn prune_at_evicts_expired_quic_and_direct_flows_only() {
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );

        let flow_ttl = pipeline.config.flow_ttl;
        let prune_now = flow_ttl.max(QUIC_FLOW_TTL);
        let fresh_at = prune_now.saturating_sub(Duration::from_secs(1));

        let expired_quic = QuicFlowKey {
            flow: test_flow(40_001, Protocol::Udp),
            version: QUIC_VERSION_1,
            dcid: QuicDcid::from_slice(&[1, 2, 3, 4]).expect("valid dcid"),
        };
        let live_quic = QuicFlowKey {
            flow: test_flow(40_002, Protocol::Udp),
            version: QUIC_VERSION_1,
            dcid: QuicDcid::from_slice(&[5, 6, 7, 8]).expect("valid dcid"),
        };
        pipeline
            .quic_flows
            .insert(expired_quic, QuicReassembly::new(Duration::ZERO));
        pipeline
            .quic_flows
            .insert(live_quic, QuicReassembly::new(fresh_at));

        let expired_direct = test_flow(40_003, Protocol::Tcp);
        let live_direct = test_flow(40_004, Protocol::Tcp);
        pipeline.mark_direct(expired_direct, Some(1), Duration::ZERO);
        pipeline.mark_direct(live_direct, Some(2), fresh_at);

        pipeline.prune_at(prune_now, true);

        assert!(!pipeline.quic_flows.contains_key(&expired_quic));
        assert!(pipeline.quic_flows.contains_key(&live_quic));
        assert!(!pipeline.direct_flows.contains_key(&expired_direct));
        assert!(pipeline.direct_flows.contains_key(&live_direct));
    }

    #[test]
    fn quic_dcid_rejects_lengths_over_rfc_limit() {
        assert!(QuicDcid::from_slice(&[]).is_some());
        assert!(QuicDcid::from_slice(&[0xaa; 20]).is_some());
        assert!(QuicDcid::from_slice(&[0xaa; 21]).is_none());
        assert_ne!(
            QuicDcid::from_slice(&[0u8; 1]),
            QuicDcid::from_slice(&[0u8; 2])
        );
    }

    #[test]
    fn quic_flow_rate_limits_full_prune_when_at_capacity() {
        let mut quic_flows = HashMap::new();
        let mut last_full_prune = Some(Duration::from_secs(100));
        for index in 0..MAX_QUIC_FLOWS {
            let key = QuicFlowKey {
                flow: test_flow(
                    10_000 + u16::try_from(index).expect("fits u16"),
                    Protocol::Udp,
                ),
                version: QUIC_VERSION_1,
                dcid: QuicDcid::from_slice(&[1, 2, 3, 4]).expect("valid dcid"),
            };
            quic_flows.insert(key, QuicReassembly::new(Duration::ZERO));
        }

        let new_key = QuicFlowKey {
            flow: test_flow(20_000, Protocol::Udp),
            version: QUIC_VERSION_1,
            dcid: QuicDcid::from_slice(&[9, 9, 9, 9]).expect("valid dcid"),
        };

        // Within QUIC_FULL_PRUNE_INTERVAL (100.5s - 100s < 1s): no full scan, fail-open None.
        let before_interval = Duration::from_secs(100) + Duration::from_millis(500);
        assert!(Pipeline::<
            FakePacketSource,
            FakePacketSink,
            FakeClock,
            FakeMetrics,
            InMemoryResolver,
            DirectController,
        >::quic_flow(
            &mut quic_flows,
            &mut last_full_prune,
            new_key,
            before_interval
        )
        .is_none());
        assert_eq!(quic_flows.len(), MAX_QUIC_FLOWS);

        // After QUIC_FULL_PRUNE_INTERVAL (101s - 100s >= 1s): retains expired entries and admits.
        let after_interval = Duration::from_secs(101);
        assert!(Pipeline::<
            FakePacketSource,
            FakePacketSink,
            FakeClock,
            FakeMetrics,
            InMemoryResolver,
            DirectController,
        >::quic_flow(
            &mut quic_flows,
            &mut last_full_prune,
            new_key,
            after_interval
        )
        .is_some());
        assert_eq!(quic_flows.len(), 1);
        assert_eq!(last_full_prune, Some(after_interval));
    }
}

#[cfg(test)]
mod t2_auto_ttl_and_wssize_tests {
    use super::*;
    use crate::resolver::InMemoryResolver;
    use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
    use adpi_model::{DomainName, Protocol};
    use adpi_packet::tcp_checksum;
    use adpi_strategies::{
        AutoTtl, CompositeProfile, FakeClientHelloTemplate, FakeTlsOptions, FakeTlsProfile,
    };
    use std::net::Ipv4Addr;

    use super::tests::generate;

    fn test_flow(port: u16) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            port,
            TLS_PORT,
            Protocol::Tcp,
        )
    }

    fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
        packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
        fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
        fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
        packet
    }

    fn inbound_synack(client_port: u16, seq: u32, ttl: u8) -> PacketRecord {
        let packet = generate::tcp_packet(TLS_PORT, seq, TCP_FLAG_SYN | TCP_FLAG_ACK, b"");
        let mut bytes = packet.bytes().to_vec();
        bytes[8] = ttl;
        bytes[20..22].copy_from_slice(&TLS_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    fn auto_ttl_fake_options(split_at: usize) -> FakeTlsOptions {
        FakeTlsOptions {
            sni: DomainName::parse("decoy.example").expect("valid decoy"),
            ttl: 3,
            repeats: 1,
            seq_offset: 0,
            split_at,
            split_positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 0,
            ip_id_zero: false,
            badsum: false,
            auto_ttl: Some(AutoTtl {
                delta: 2,
                min: 2,
                max: 16,
            }),
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
            template: FakeClientHelloTemplate::default(),
        }
    }

    #[test]
    fn held_release_plan_applies_auto_ttl_context_and_wssize_clamp() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let cut = hello.len() / 2;
        let flow = test_flow(41_501);
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );

        let cut_u32 = u32::try_from(cut).expect("cut fits in u32");
        let p1 = with_source_port(
            generate::tcp_packet(TLS_PORT, 2, 0x10, &hello[..cut]),
            41_501,
        );
        let p2 = with_source_port(
            generate::tcp_packet(TLS_PORT, 2 + cut_u32, 0x18, &hello[cut..]),
            41_501,
        );
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        let _ = state.observe(None, 2, &hello[..cut], 0x10, Duration::ZERO);
        state.start_hold(&p1, &hello[..cut], 0x10, Duration::ZERO);
        assert_eq!(
            state.observe(Some(&p2), 2 + cut_u32, &hello[cut..], 0x18, Duration::ZERO),
            SegmentedObserve::Complete
        );
        pipeline.segmented_client_hellos.insert(flow, state);

        let fake = FakeTlsProfile::with_options(auto_ttl_fake_options(0)).expect("fake profile");
        let split = TlsRecordSplitProfile::new(20).expect("split profile");
        let composite = CompositeProfile::new(Some(fake), Some(split)).expect("composite");
        let strategy = Strategy::new(
            StrategyId::new("composite_auto_wssize"),
            StrategyProfile::Composite(composite),
        )
        .with_window_size(Some(2));

        let ctx = ApplyContext {
            server_hops: Some(10),
            injector_hops: None,
        };
        let (plan, tail_bytes) = pipeline
            .held_release_plan_with_context(&flow, &strategy, DEFAULT_MSS, ctx)
            .expect("held release plan");
        assert_eq!(tail_bytes, 0);
        assert_eq!(plan.fake_packets.len(), 1);
        let fake_view =
            PacketView::parse(&plan.fake_packets[0].bytes, &plan.fake_packets[0].address)
                .expect("fake parses");
        assert_eq!(
            fake_view.ttl(),
            8,
            "auto_ttl with 10 server_hops and delta=2 must emit TTL=8 instead of fallback 3"
        );
        assert_eq!(plan.outputs.len(), 2);
        for output in &plan.outputs {
            let win_off = usize::from(output.bytes[0] & 0x0f) * 4 + 14;
            assert_eq!(
                u16::from_be_bytes([output.bytes[win_off], output.bytes[win_off + 1]]),
                2,
                "wssize must clamp every real output"
            );
            assert_eq!(
                u16::from_be_bytes([output.bytes[36], output.bytes[37]]),
                tcp_checksum(&output.bytes).expect("tcp checksum"),
                "wssize must repair TCP checksum"
            );
        }
    }

    #[test]
    fn cold_flow_segmented_client_hello_uses_synack_hops_and_wssize_end_to_end() {
        struct ApplyComposite;
        impl Controller for ApplyComposite {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Apply(StrategyId::new("auto_wssize"))
            }

            fn observe(&self, _event: &AuditEvent) {}
        }

        let fake = FakeTlsProfile::with_options(auto_ttl_fake_options(20)).expect("fake");
        let strategy = Strategy::new(
            StrategyId::new("auto_wssize"),
            StrategyProfile::FakeTls(fake),
        )
        .with_window_size(Some(4));
        let config = PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplyComposite);

        let client_port = 41_502_u16;
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let cut = hello.len() / 2;
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 100, 0x02, b""), client_port);
        // SYN-ACK with TTL=54 -> 64 - 54 = 10 server_hops -> auto_ttl (delta=2) = 8.
        let synack = inbound_synack(client_port, 1, 54);
        let cut_u32 = u32::try_from(cut).expect("cut fits in u32");
        let part1 = with_source_port(
            generate::tcp_packet(TLS_PORT, 101, 0x10, &hello[..cut]),
            client_port,
        );
        let part2 = with_source_port(
            generate::tcp_packet(TLS_PORT, 101 + cut_u32, 0x18, &hello[cut..]),
            client_port,
        );

        pipeline.process(syn).expect("SYN");
        pipeline.process(synack).expect("SYN-ACK");
        assert_eq!(pipeline.process(part1).expect("part1"), PipelineStep::Held);
        assert_eq!(pipeline.process(part2).expect("part2"), PipelineStep::Held);

        assert_eq!(pipeline.pending_delivery.len(), 2);
        for (index, item) in pipeline.pending_delivery.iter().enumerate() {
            match item {
                PendingDelivery::Rewritten { output, fakes, .. } => {
                    if index == 0 {
                        assert_eq!(fakes.len(), 1);
                        let fake_view = PacketView::parse(&fakes[0].bytes, &fakes[0].address)
                            .expect("fake parses");
                        assert_eq!(
                            fake_view.ttl(),
                            8,
                            "cold flow must use SYN-ACK hint hops before TcpObservation::Hello"
                        );
                    } else {
                        assert!(fakes.is_empty());
                    }
                    let win_off = usize::from(output.bytes[0] & 0x0f) * 4 + 14;
                    assert_eq!(
                        u16::from_be_bytes([output.bytes[win_off], output.bytes[win_off + 1]]),
                        4,
                        "wssize must clamp released outputs"
                    );
                }
                other => panic!("expected Rewritten delivery, got {other:?}"),
            }
        }
    }

    #[test]
    fn held_release_fails_open_when_seqovl_pattern_is_not_real() {
        use adpi_strategies::{
            CompositeProfile, SeqOvlPattern, TlsRecordSplitProfile, TlsSplitPosition,
        };

        let port = 42_203_u16;
        let flow = FlowKey::new(
            IpAddr::V4(Ipv4Addr::from(generate::CLIENT_IP)),
            IpAddr::V4(Ipv4Addr::from(generate::SERVER_IP)),
            port,
            TLS_PORT,
            Protocol::Tcp,
        );
        let full_hello = with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 100),
            port,
        );
        let payload = {
            let parsed = PacketView::parse(full_hello.bytes(), &full_hello.addr).expect("parses");
            parsed.tcp_payload().expect("tcp payload").to_vec()
        };
        let expected_len = payload.len();

        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );
        let held = HeldClientHello {
            segments: vec![HeldSegment {
                packet: full_hello,
                seq: 100,
                flags: 0x18,
                offset: 0,
                len: expected_len,
            }],
            payload: payload.clone(),
            started: Duration::from_secs(0),
        };
        pipeline.segmented_client_hellos.insert(
            flow,
            SegmentedClientHello {
                origin: 100,
                flow_first_seen: Duration::from_secs(0),
                next_seq: 100 + u32::try_from(expected_len).expect("fits u32"),
                prefix: payload,
                expected_len: Some(expected_len),
                total_len: expected_len,
                fragments: 2,
                invalid: false,
                last_seen: Duration::from_secs(0),
                held: Some(held),
            },
        );

        let pattern_split = TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::SNI])
            .expect("valid positions")
            .with_desync(false, 480)
            .expect("valid desync")
            .with_seqovl_pattern(SeqOvlPattern::Google)
            .expect("valid pattern");
        let flat = Strategy::new(
            StrategyId::new("tls_split_pat"),
            StrategyProfile::TlsRecordSplit(pattern_split.clone()),
        );
        // Проверка `boundaries[0] < seqovl` выполняется только для
        // `SeqOvlPattern::Real`; профили с decoy-паттерном (`Google`) строят
        // план выпуска через `held_synthetic_plan`.
        let (flat_plan, flat_tail) = pipeline
            .held_release_plan(&flow, &flat, 1460)
            .expect("flat TlsRecordSplit with non-Real seqovl_pattern builds held release plan");
        assert_eq!(flat_tail, 0);
        assert!(flat_plan.outputs.len() >= 2);

        let composite = Strategy::new(
            StrategyId::new("comp_pat"),
            StrategyProfile::Composite(
                CompositeProfile::new(None, Some(pattern_split)).expect("valid composite"),
            ),
        );
        let (composite_plan, composite_tail) = pipeline
            .held_release_plan(&flow, &composite, 1460)
            .expect("Composite with non-Real seqovl_pattern builds held release plan");
        assert_eq!(composite_tail, 0);
        assert!(composite_plan.outputs.len() >= 2);
    }
}

#[cfg(test)]
mod test_override_pipeline_tests {
    use super::tests::generate;
    use super::{
        fix_ipv4_checksum, fix_tcp_checksum, Pipeline, PipelineConfig, PipelineStep,
        HANDSHAKE_FAILURE_METRIC, MAX_CLIENT_HELLO_RETRANSMITS, TCP_FLAG_ACK, TCP_FLAG_RST,
        TCP_FLAG_SYN, TLS_PORT,
    };
    use crate::resolver::InMemoryResolver;
    use crate::rules::RuleKey;
    use crate::selection::{SelectionPolicy, SelectionRuntime, SelectorController};
    use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
    use crate::traits::{Clock, Controller};
    use adpi_model::{DomainName, FlowKey, PacketAddr, PacketRecord, Protocol, StrategyId};
    use adpi_strategies::Strategy;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    fn test_flow(port: u16) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::from(generate::CLIENT_IP)),
            IpAddr::V4(Ipv4Addr::from(generate::SERVER_IP)),
            port,
            TLS_PORT,
            Protocol::Tcp,
        )
    }

    fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
        packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
        fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
        fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
        packet
    }

    fn inbound_tcp_with_ttl(client_port: u16, seq: u32, flags: u8, ttl: u8) -> PacketRecord {
        let packet = generate::tcp_packet(TLS_PORT, seq, flags, b"");
        let mut bytes = packet.bytes().to_vec();
        bytes[8] = ttl;
        bytes[20..22].copy_from_slice(&TLS_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    #[test]
    fn pipeline_test_override_apply_isolates_verdicts_health_and_selector_on_rst_retransmit_and_timeout(
    ) {
        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let rule_key = RuleKey::domain(domain.clone());
        let dst_ip = Ipv4Addr::from(generate::SERVER_IP);
        let primary_id = StrategyId::new("split_primary");
        let alt_id = StrategyId::new("split_alt");

        let primary = Strategy::tls_record_split(primary_id.clone(), 24).expect("primary profile");
        let alt = Strategy::tls_record_split(alt_id.clone(), 16).expect("alt profile");

        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![primary_id.clone(), alt_id.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );

        let clock = FakeClock::new();
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![primary, alt].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            clock.clone(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(controller);
        let flow_ttl = pipeline.config.flow_ttl;

        runtime.set_test_override(
            domain.clone(),
            Some(alt_id.clone()),
            Duration::from_secs(15),
        );

        // Flows 1 & 2: SYN -> SYN-ACK (TTL=54) -> ClientHello (override Apply alt_id) ->
        // MAX_CLIENT_HELLO_RETRANSMITS retransmits -> inbound injector-like RST (TTL=60).
        let mut flows = Vec::new();
        for port in [42_101_u16, 42_102_u16] {
            let flow = test_flow(port);
            let syn =
                with_source_port(generate::tcp_packet(TLS_PORT, 100, TCP_FLAG_SYN, b""), port);
            let synack = inbound_tcp_with_ttl(port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);
            let hello = with_source_port(
                generate::tls_client_hello(generate::ALLOWED_HOST, 101),
                port,
            );

            assert!(matches!(
                pipeline.process(syn).expect("SYN"),
                PipelineStep::Forwarded(_)
            ));
            assert!(matches!(
                pipeline.process(synack).expect("SYN-ACK"),
                PipelineStep::Forwarded(_)
            ));
            assert!(matches!(
                pipeline.process(hello.clone()).expect("ClientHello"),
                PipelineStep::Injected(_)
            ));
            assert!(pipeline.controller().is_override_flow(&flow));
            let pending = pipeline
                .pending_handshakes
                .get(&flow)
                .expect("pending handshake created for Apply");
            assert_eq!(pending.strategy, alt_id);
            assert!(!pending.observes);

            for _ in 0..MAX_CLIENT_HELLO_RETRANSMITS {
                clock.advance(Duration::from_millis(50));
                assert!(matches!(
                    pipeline.process(hello.clone()).expect("retransmit"),
                    PipelineStep::Forwarded(_)
                ));
            }

            clock.advance(Duration::from_millis(50));
            let rst = inbound_tcp_with_ttl(port, 2, TCP_FLAG_RST, 60);
            assert!(matches!(
                pipeline.process(rst).expect("inbound RST"),
                PipelineStep::Forwarded(_)
            ));
            flows.push(flow);
        }

        // Flow 3: override Apply followed by clear_test_override() BEFORE timeout reap.
        let flow3_port = 42_103_u16;
        let flow3 = test_flow(flow3_port);
        let syn3 = with_source_port(
            generate::tcp_packet(TLS_PORT, 200, TCP_FLAG_SYN, b""),
            flow3_port,
        );
        let synack3 = inbound_tcp_with_ttl(flow3_port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);
        let hello3 = with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 201),
            flow3_port,
        );
        assert!(matches!(
            pipeline.process(syn3).expect("SYN 3"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(synack3).expect("SYN-ACK 3"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(hello3).expect("ClientHello 3"),
            PipelineStep::Injected(_)
        ));
        assert!(pipeline.controller().is_override_flow(&flow3));
        flows.push(flow3);

        runtime.clear_test_override();
        assert!(
            pipeline.controller().is_override_flow(&flow3),
            "flow decided under override stays isolated after clear_test_override()"
        );

        // Expire all pending override handshakes via reap_expired_handshakes -> Timeout path.
        clock.advance(flow_ttl + Duration::from_secs(1));
        let now = clock.now();
        pipeline.reap_expired_handshakes(now, false);

        for flow in &flows {
            assert!(!pipeline.controller().is_override_flow(flow));
            assert!(pipeline.verdicts.ban_for(flow).is_none());
            assert!(!pipeline.verdicts.has_evidence(flow));
            assert!(!pipeline.verdicts.is_recent_hello(flow, now));
            assert!(pipeline.verdicts.reset_origin(flow).is_none());
        }
        assert!(!pipeline.verdicts.is_banned(&rule_key, dst_ip, &alt_id, now));
        assert!(!pipeline
            .verdicts
            .is_banned(&rule_key, dst_ip, &primary_id, now));
        assert!(!pipeline.verdicts.tcp_failing(dst_ip, now));

        assert!(
            pipeline.health.endpoint(&rule_key, dst_ip).is_none(),
            "HealthLedger must not record Hello/RST/Retransmit/Timeout for override flows"
        );
        assert_eq!(metrics.counter("detect.injected_reset"), 0);
        assert_eq!(metrics.counter("detect.tls_failing"), 0);
        assert_eq!(metrics.counter("detect.throttled"), 0);
        assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);

        assert_eq!(
            pipeline
                .controller()
                .global_breaker()
                .failures_in_window(now),
            0
        );
        assert!(pipeline.controller().domain_state(&domain).is_none());
        assert!(runtime.status().domains.is_empty());

        // Subsequent normal flow after clear_test_override() chooses the primary strategy.
        let normal_port = 42_104_u16;
        let normal_flow = test_flow(normal_port);
        let normal_syn = with_source_port(
            generate::tcp_packet(TLS_PORT, 300, TCP_FLAG_SYN, b""),
            normal_port,
        );
        let normal_synack = inbound_tcp_with_ttl(normal_port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);
        let normal_hello = with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 301),
            normal_port,
        );
        assert!(matches!(
            pipeline.process(normal_syn).expect("normal SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(normal_synack).expect("normal SYN-ACK"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(normal_hello).expect("normal ClientHello"),
            PipelineStep::Injected(_)
        ));

        assert_eq!(
            pipeline.controller().pinned_strategy(&normal_flow),
            Some(primary_id.clone())
        );
        assert_eq!(
            pipeline
                .pending_handshakes
                .get(&normal_flow)
                .expect("normal pending handshake")
                .strategy,
            primary_id
        );
        let status = pipeline.controller().selection_status();
        assert_eq!(status.domains.len(), 1);
        assert_eq!(status.domains[0].active_strategy, Some(primary_id));
        assert!(status.domains[0].quarantined.is_empty());
        assert!(status.domains[0].would_switch.is_none());
    }

    #[test]
    fn pipeline_test_override_direct_isolates_verdicts_health_and_preserves_primary_strategy() {
        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let rule_key = RuleKey::domain(domain.clone());
        let dst_ip = Ipv4Addr::from(generate::SERVER_IP);
        let primary_id = StrategyId::new("split_primary");
        let primary = Strategy::tls_record_split(primary_id.clone(), 24).expect("primary profile");

        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![primary_id.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );

        let clock = FakeClock::new();
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![primary].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            clock.clone(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(controller);
        let flow_ttl = pipeline.config.flow_ttl;

        runtime.set_test_override(domain.clone(), None, Duration::from_secs(15));

        let port = 42_201_u16;
        let flow = test_flow(port);
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 100, TCP_FLAG_SYN, b""), port);
        let synack = inbound_tcp_with_ttl(port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);
        let hello = with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 101),
            port,
        );

        assert!(matches!(
            pipeline.process(syn).expect("SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(synack).expect("SYN-ACK"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline
                .process(hello.clone())
                .expect("Direct override ClientHello"),
            PipelineStep::Forwarded(_)
        ));
        assert!(pipeline.controller().is_override_flow(&flow));
        assert!(!pipeline.pending_handshakes.contains_key(&flow));

        for _ in 0..MAX_CLIENT_HELLO_RETRANSMITS {
            clock.advance(Duration::from_millis(50));
            assert!(matches!(
                pipeline.process(hello.clone()).expect("retransmit"),
                PipelineStep::Forwarded(_)
            ));
        }
        clock.advance(Duration::from_millis(50));
        let rst = inbound_tcp_with_ttl(port, 2, TCP_FLAG_RST, 60);
        assert!(matches!(
            pipeline.process(rst).expect("inbound RST"),
            PipelineStep::Forwarded(_)
        ));

        runtime.clear_test_override();
        clock.advance(flow_ttl + Duration::from_secs(1));
        let now = clock.now();
        pipeline.reap_expired_handshakes(now, false);

        assert!(pipeline.verdicts.ban_for(&flow).is_none());
        assert!(!pipeline.verdicts.has_evidence(&flow));
        assert!(!pipeline.verdicts.is_recent_hello(&flow, now));
        assert!(!pipeline
            .verdicts
            .is_banned(&rule_key, dst_ip, &primary_id, now));
        assert!(pipeline.health.endpoint(&rule_key, dst_ip).is_none());
        assert_eq!(metrics.counter("detect.injected_reset"), 0);
        assert_eq!(metrics.counter("detect.tls_failing"), 0);
        assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);

        let normal_port = 42_202_u16;
        let normal_flow = test_flow(normal_port);
        let normal_syn = with_source_port(
            generate::tcp_packet(TLS_PORT, 300, TCP_FLAG_SYN, b""),
            normal_port,
        );
        let normal_synack = inbound_tcp_with_ttl(normal_port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);
        let normal_hello = with_source_port(
            generate::tls_client_hello(generate::ALLOWED_HOST, 301),
            normal_port,
        );
        assert!(matches!(
            pipeline.process(normal_syn).expect("normal SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(normal_synack).expect("normal SYN-ACK"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(normal_hello).expect("normal ClientHello"),
            PipelineStep::Injected(_)
        ));
        assert_eq!(
            pipeline.controller().pinned_strategy(&normal_flow),
            Some(primary_id)
        );
    }

    #[test]
    fn pipeline_counts_tls_ech_seen_without_bypassing_strategy_and_records_name_source() {
        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let primary_id = StrategyId::new("split_primary");
        let primary = Strategy::tls_record_split(primary_id.clone(), 24).expect("primary profile");

        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![primary_id.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let controller =
            SelectorController::with_runtime(SelectionPolicy::default(), candidates, runtime);
        let clock = FakeClock::new();
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![primary].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            clock,
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(controller);

        let port = 42_301_u16;
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 100, TCP_FLAG_SYN, b""), port);
        let synack = inbound_tcp_with_ttl(port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);

        // Build a valid TLS ClientHello with SNI followed by ECH (0xfe0d).
        let name = generate::ALLOWED_HOST.as_bytes();
        let list_len = 1 + 2 + name.len();
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(2 + list_len).expect("fits").to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(list_len).expect("fits").to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&u16::try_from(name.len()).expect("fits").to_be_bytes());
        extensions.extend_from_slice(name);
        extensions.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&u16::try_from(extensions.len()).expect("fits").to_be_bytes());
        body.extend_from_slice(&extensions);

        let hs_len = u32::try_from(body.len()).expect("fits");
        let mut tls_payload = vec![adpi_packet::tls::TLS_CONTENT_TYPE_HANDSHAKE, 3, 1];
        tls_payload.extend_from_slice(&u16::try_from(4 + body.len()).expect("fits").to_be_bytes());
        tls_payload.push(1);
        tls_payload.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        tls_payload.extend_from_slice(&body);

        let hello = with_source_port(
            generate::tcp_packet(
                TLS_PORT,
                101,
                adpi_packet::TCP_FLAG_PSH | TCP_FLAG_ACK,
                &tls_payload,
            ),
            port,
        );

        assert!(matches!(
            pipeline.process(syn).expect("SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(synack).expect("SYN-ACK"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(hello).expect("ECH ClientHello"),
            PipelineStep::Injected(_)
        ));
        assert_eq!(metrics.counter(crate::CounterId::TlsEchSeen.name()), 1);
        let status = pipeline.controller().selection_status();
        assert_eq!(status.domains.len(), 1);
        assert_eq!(status.domains[0].active_strategy, Some(primary_id));
        assert_eq!(status.domains[0].name_source, Some("tls_sni"));
    }

    #[test]
    fn pipeline_counts_tls_ech_seen_for_reassembled_client_hello() {
        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let primary_id = StrategyId::new("split_primary");
        let primary = Strategy::tls_record_split(primary_id.clone(), 24).expect("primary profile");

        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![primary_id.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let controller =
            SelectorController::with_runtime(SelectionPolicy::default(), candidates, runtime);
        let clock = FakeClock::new();
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![primary].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            clock,
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(controller);

        let port = 42_302_u16;
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 100, TCP_FLAG_SYN, b""), port);
        let synack = inbound_tcp_with_ttl(port, 1, TCP_FLAG_SYN | TCP_FLAG_ACK, 54);

        // Build a valid TLS ClientHello with SNI followed by ECH (0xfe0d).
        let name = generate::ALLOWED_HOST.as_bytes();
        let list_len = 1 + 2 + name.len();
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(2 + list_len).expect("fits").to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(list_len).expect("fits").to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&u16::try_from(name.len()).expect("fits").to_be_bytes());
        extensions.extend_from_slice(name);
        extensions.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&u16::try_from(extensions.len()).expect("fits").to_be_bytes());
        body.extend_from_slice(&extensions);

        let hs_len = u32::try_from(body.len()).expect("fits");
        let mut tls_payload = vec![adpi_packet::tls::TLS_CONTENT_TYPE_HANDSHAKE, 3, 1];
        tls_payload.extend_from_slice(&u16::try_from(4 + body.len()).expect("fits").to_be_bytes());
        tls_payload.push(1);
        tls_payload.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        tls_payload.extend_from_slice(&body);

        let cut = tls_payload.len() / 2;
        let cut_u32 = u32::try_from(cut).expect("cut fits in u32");
        let seg1 = with_source_port(
            generate::tcp_packet(TLS_PORT, 101, 0x10, &tls_payload[..cut]),
            port,
        );
        let seg2 = with_source_port(
            generate::tcp_packet(
                TLS_PORT,
                101 + cut_u32,
                adpi_packet::TCP_FLAG_PSH | TCP_FLAG_ACK,
                &tls_payload[cut..],
            ),
            port,
        );

        assert!(matches!(
            pipeline.process(syn).expect("SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(synack).expect("SYN-ACK"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.process(seg1).expect("ECH ClientHello segment 1"),
            PipelineStep::Held
        ));
        assert!(matches!(
            pipeline.process(seg2).expect("ECH ClientHello segment 2"),
            PipelineStep::Held
        ));
        assert_eq!(metrics.counter(crate::CounterId::TlsEchSeen.name()), 1);
        let status = pipeline.controller().selection_status();
        assert_eq!(status.domains.len(), 1);
        assert_eq!(status.domains[0].active_strategy, Some(primary_id));
        assert_eq!(status.domains[0].name_source, Some("tls_sni_reassembled"));
    }
}
