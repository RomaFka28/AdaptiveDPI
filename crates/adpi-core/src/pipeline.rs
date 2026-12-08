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
    fix_ipv4_checksum, fix_tcp_checksum, fnv1a64, fragment_udp_datagram,
    quic::{parse_quic_initial, QuicCryptoFragment, QUIC_INITIAL_MIN_DATAGRAM_LEN},
    tls::{
        client_hello_record_len, extract_sni_from_partial_handshake, TLS_CONTENT_TYPE_HANDSHAKE,
    },
    PacketView, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_MIN_HEADER_LEN,
};
use adpi_strategies::{
    mss::limit_plan, quic_fake, voice_fake, OutPacket, OutPacketKind, Strategy, StrategyProfile,
    TlsRecordSplitProfile, TransformPlan,
};

use crate::classify::{
    classify_by_ip_at, segment_outcome, SegmentOutcome, HTTP_PORT, MAX_HANDSHAKE_BYTES, TLS_PORT,
};
use crate::decision::MIN_FLOW_TTL;
pub use crate::decision::{PipelineConfig, PipelineStep};
use crate::flow_table::{FlowEntry, FlowTable, FlowTableConfig, FlowUpdate};
use crate::health::{HealthLedger, TcpObservation};
use crate::metric_names::{
    CounterId, ADAPTER_FAIL_OPEN_METRIC, HANDSHAKE_FAILURE_METRIC, HANDSHAKE_LATENCY_METRIC,
    HANDSHAKE_SUCCESS_METRIC,
};
use crate::rules::RuleKey;
use crate::traits::{
    Clock, Controller, DomainResolver, FlowProbeOwnership, HandshakeOutcome, Metrics, PacketSink,
    PacketSource,
};
use crate::verdicts::{RstOrigin, Verdict, VerdictState, DEFAULT_VERDICT_TTL};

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
}

impl PendingHandshake {
    fn new(
        now: Duration,
        key: RuleKey,
        strategy: StrategyId,
        observes: bool,
        client_hello: Option<ClientHelloId>,
        probe_ownership: FlowProbeOwnership,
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
}

impl QuicOutcome {
    fn simple(kind: QuicKind) -> Self {
        Self {
            kind,
            reassembled: false,
        }
    }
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
/// Maximum CRYPTO bytes kept per flow.
const MAX_QUIC_CRYPTO_BYTES: usize = 8 * 1024;
/// Maximum CRYPTO fragments kept per flow.
const MAX_QUIC_FRAGMENTS: usize = 16;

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
        if fragment.data.is_empty()
            || self.fragments.len() >= MAX_QUIC_FRAGMENTS
            || self.bytes.saturating_add(fragment.data.len()) > MAX_QUIC_CRYPTO_BYTES
            || self.fragments.contains_key(&fragment.offset)
        {
            return false;
        }
        self.bytes += fragment.data.len();
        self.fragments
            .insert(fragment.offset, fragment.data.clone());
        true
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
    /// Последнее опубликованное значение счётчика поздних событий.
    last_late_events: u64,
    direct_flows: HashMap<FlowKey, DirectFlow>,
    pending_handshakes: HashMap<FlowKey, PendingHandshake>,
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
    /// Bounded CRYPTO reassembly for opt-in QUIC Initials, keyed by flow.
    quic_flows: HashMap<FlowKey, QuicReassembly>,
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
            last_late_events: 0,
            direct_flows: HashMap::new(),
            pending_handshakes: HashMap::new(),
            pinned_strategies: HashMap::new(),
            retained_strategies: HashSet::new(),
            segmented_client_hellos: HashMap::new(),
            pending_delivery: VecDeque::new(),
            held_bytes: 0,
            held_count: 0,
            held_deadlines: BinaryHeap::new(),
            quic_flows: HashMap::new(),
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
            last_late_events: self.last_late_events,
            direct_flows: self.direct_flows,
            pending_handshakes: self.pending_handshakes,
            pinned_strategies: self.pinned_strategies,
            retained_strategies: self.retained_strategies,
            segmented_client_hellos: self.segmented_client_hellos,
            pending_delivery: self.pending_delivery,
            held_bytes: self.held_bytes,
            held_count: self.held_count,
            held_deadlines: self.held_deadlines,
            quic_flows: self.quic_flows,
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
    /// gate in [`Self::maybe_reap_handshakes`]. Sharing that gate would starve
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
        let _ = catch_unwind(AssertUnwindSafe(|| self.health.prune(now)));
        let _ = catch_unwind(AssertUnwindSafe(|| self.verdicts.prune(now)));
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
    fn enqueue_release(&mut self, plan: TransformPlan) -> PipelineStep {
        let original = plan.original.clone();
        let mut fakes = plan.fake_packets;
        for (index, output) in plan.outputs.into_iter().enumerate() {
            self.pending_delivery.push_back(PendingDelivery::Rewritten {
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
    fn held_release_plan(
        &self,
        flow: &FlowKey,
        strategy: &Strategy,
        mss: usize,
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
            StrategyProfile::TlsRecordSplit(profile) => (
                profile.boundaries(first)?,
                profile.disorder(),
                profile.seqovl(),
                Vec::new(),
            ),
            StrategyProfile::FakeTls(profile) => {
                let fakes = held_fake_packets(strategy, held, state.origin, expected)?;
                let split = profile.real_split_profile();
                let (boundaries, disorder, seqovl) = held_split_parameters(split.as_ref(), first);
                (boundaries, disorder, seqovl, fakes)
            }
            StrategyProfile::Composite(profile) => {
                let fakes = if profile.fake().is_some() {
                    held_fake_packets(strategy, held, state.origin, expected)?
                } else {
                    Vec::new()
                };
                let (boundaries, disorder, seqovl) = held_split_parameters(profile.split(), first);
                (boundaries, disorder, seqovl, fakes)
            }
            StrategyProfile::Direct => return None,
        };
        held_release_plan(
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
        )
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
                    self.pending_delivery
                        .push_front(PendingDelivery::Rewritten {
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

        // Opt-in UDP/QUIC branch. It runs before the TCP-only guard and never
        // rewrites the captured datagram in place: fakes are separate impostor
        // packets and the original is delivered exactly once after them, unless
        // `fragment_bytes` replaces it with two IPv4 fragments.
        if let Some(datagram) = view.udp() {
            if packet.addr.direction == PacketDirection::Outbound {
                if let Some(config) = self.config.quic.as_ref() {
                    if datagram.header.dst_port == QUIC_PORT {
                        return self.process_quic(packet);
                    }
                    // Opt-in Discord voice branch: fakes are separate impostor
                    // datagrams and the captured packet is forwarded unchanged.
                    if let Some(profile) = config.voice {
                        // Only discovery/STUN announcements are decoyed; media
                        // keeps the direct path and is not a fail-open case.
                        if voice_fake::is_voice_port(datagram.header.dst_port)
                            && voice_fake::is_discovery_payload(datagram.payload)
                        {
                            let fakes = voice_fake::fake_datagrams(&view, profile);
                            return self.process_voice(packet, fakes);
                        }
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
            let evidence = inbound_evidence(&view);
            let flow = view.flow_key().reversed();
            let mss = view.tcp_mss();
            let ttl = view.ipv4().ttl;
            let flags = view.tcp().map_or(0, |tcp| tcp.header.flags);
            let payload_bytes = view.tcp().map_or(0, |tcp| tcp.payload.len());
            let alert = view.tcp().is_some_and(|tcp| is_tls_alert(tcp.payload));
            let relevant_port = matches!(
                view.tcp().map(|tcp| tcp.header.src_port),
                Some(HTTP_PORT | TLS_PORT)
            );
            let established = self
                .flows
                .lookup(&flow, started)
                .is_some_and(|entry| entry.has_payload());
            let result = self.forward(packet);
            self.maybe_reap_handshakes(started);
            if let Some(mss) = mss {
                self.observe_inbound_mss(&flow, mss, started);
            }
            if relevant_port {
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
                            let was_local =
                                self.verdicts.reset_origin(&flow) == Some(RstOrigin::Local);
                            let verdict = self.verdicts.on_reset(flow, ttl, started);
                            self.count_verdict(&flow, verdict, started);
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
            if let Some(evidence) = evidence {
                self.record_inbound_evidence(flow, evidence, started);
            }
            return result;
        }

        if !matches!(
            view.tcp().map(|tcp| tcp.header.dst_port),
            Some(HTTP_PORT | TLS_PORT)
        ) {
            return self.forward(packet);
        }
        self.maybe_reap_handshakes(started);

        let key = view.flow_key();
        let tcp = match view.tcp() {
            Some(tcp) => tcp,
            None => return self.forward(packet),
        };
        let payload = tcp.payload;
        if tcp.header.is_syn() {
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
                self.verdicts.on_syn(key, ip, tcp.header.seq, started);
            }
        }
        if key.dst_port == TLS_PORT && matches!(key.dst_ip, IpAddr::V4(_)) {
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
        let abort_observes = close_flags != 0
            && self
                .pending_handshakes
                .get(&key)
                .is_some_and(|pending| pending.observes);
        if abort_observes {
            self.observe_health(TcpObservation::ClientAbort { flow: key }, started);
        }
        if close_flags != 0 {
            self.observe_close_verdicts(key, close_flags, abort_observes, started);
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

        // Ограниченный осмотр потока: после лимита решённый поток уходит
        // direct без классификации, resolver, controller и стратегии. Ноль
        // отключает ветку и сохраняет прежнее поведение байт-в-байт.
        if self.cutoff_allows_fast_direct(&key, tcp.header.flags, payload.len(), started) {
            self.increment_id(CounterId::FastDirect, 1);
            return self.forward(packet);
        }

        if let Some(sticky) = self.direct_flows.get(&key).copied() {
            if sticky.until > started {
                if self.flush_held_flow(&key) {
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
            let segments = self.held_segments(&key);
            if let Some(entry) = self.flows.entry_mut(&key, started) {
                for (segment_seq, segment_payload) in segments {
                    update = entry.observe_segment(segment_seq, &segment_payload);
                }
            }
        } else if let Some(entry) = self.flows.entry_mut(&key, started) {
            update = entry.observe_segment(seq, payload);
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
                let cached = classify_by_ip_at(&self.resolver, IpAddr::V4(view.ipv4().dst), now_ms);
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
        if domain.is_none()
            && resolver_eligible
            && !payload.is_empty()
            && !incomplete
            && !non_domain
        {
            self.note_ip_verdicts(view.ipv4().dst, started);
            match catch_unwind(AssertUnwindSafe(|| {
                self.controller.decide_ip(&key, view.ipv4().dst, started)
            })) {
                Ok(decision) => ip_decision = decision,
                Err(_) => {
                    // Same contract as the domain decide_at panic: release the
                    // pin, drop the pending handshake, forward the original and
                    // record the policy_panic decision. The key is known from
                    // the destination even though the decision never returned.
                    let rule_key = RuleKey::ipv4(view.ipv4().dst);
                    let domain = rule_key.display_domain();
                    return self.fail_open_direct(&key, &domain, None, REASON_POLICY_PANIC, packet);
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
                let destination = RuleKey::ipv4(view.ipv4().dst);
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
        let mut held_tail_bytes = 0_usize;
        let plan = if held_complete {
            // Все сегменты первого полёта ещё в pipeline: можно переписать
            // сообщение целиком по профилю стратегии.
            match self.held_release_plan(&key, &strategy, mss) {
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
                strategy.apply(&view)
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
        // Capture probe ownership while the pin is still alive: a Timeout may
        // be published after the selector's pin TTL released it.
        let probe_ownership = catch_unwind(AssertUnwindSafe(|| {
            self.controller.flow_probe_ownership(&key)
        }))
        .unwrap_or_default();
        if key.dst_port == TLS_PORT {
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
        }
        self.pending_handshakes.insert(
            key,
            PendingHandshake::new(
                started,
                rule_key,
                strategy_id.clone(),
                key.dst_port == TLS_PORT,
                client_hello,
                probe_ownership,
            ),
        );
        let held_release = held_complete;
        let result = if held_release {
            Ok(self.enqueue_release(plan))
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
    fn process_quic(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment_id(CounterId::UdpCaptured, 1);
        let outcome = self.quic_outcome(&packet);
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
            QuicKind::Faked => {
                self.increment_id(CounterId::UdpInitial, 1);
                self.increment_id(CounterId::UdpFailOpen, 1);
                return self.forward(packet);
            }
        };

        for output in &fakes {
            let address = output_address(output);
            match self.deliver_parts(&output.bytes, &address) {
                Ok(()) => self.increment_id(CounterId::UdpFakeSent, 1),
                Err(DeliveryError::Failed(_)) => {
                    self.increment_id(CounterId::SinkErrors, 1);
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return self.forward(packet);
                }
                Err(DeliveryError::Panicked) => {
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return self.forward(packet);
                }
            }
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

    /// Sends the opt-in voice fake burst and then the original datagram.
    ///
    /// The captured packet is never modified. An empty burst or a sink error
    /// leaves the original as the only copy, so this branch is fail-open by
    /// construction: voice media is never dropped because a fake failed.
    fn process_voice(
        &mut self,
        packet: PacketRecord,
        fakes: Vec<OutPacket>,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment_id(CounterId::UdpCaptured, 1);
        if fakes.is_empty() {
            self.increment_id(CounterId::UdpFailOpen, 1);
            return self.forward(packet);
        }
        for output in &fakes {
            let address = output_address(output);
            match self.deliver_parts(&output.bytes, &address) {
                Ok(()) => self.increment_id(CounterId::UdpFakeSent, 1),
                Err(DeliveryError::Failed(_)) => {
                    self.increment_id(CounterId::SinkErrors, 1);
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return self.forward(packet);
                }
                Err(DeliveryError::Panicked) => {
                    self.increment_id(CounterId::UdpFailOpen, 1);
                    return self.forward(packet);
                }
            }
        }
        self.forward(packet)
    }

    /// Inspects one datagram for a decryptable, allowlisted QUIC Initial.
    ///
    /// Fragments that do not yet yield an SNI are buffered per flow, so the
    /// call mutates the bounded reassembly map. The captured datagram itself is
    /// never modified.
    fn quic_outcome(&mut self, packet: &PacketRecord) -> QuicOutcome {
        let Some(config) = self.config.quic.clone() else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        let Ok(view) = PacketView::parse(&packet.bytes, &packet.addr) else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        let Some(datagram) = view.udp() else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        if datagram.payload.len() < QUIC_INITIAL_MIN_DATAGRAM_LEN {
            return QuicOutcome::simple(QuicKind::NotInitial);
        }
        let Ok(initial) = parse_quic_initial(datagram.payload) else {
            return QuicOutcome::simple(QuicKind::NotInitial);
        };
        if let Some(sni) = initial.sni.as_deref() {
            let Some(now) = self.clock_now() else {
                return QuicOutcome::simple(QuicKind::NoSni);
            };
            let key = view.flow_key();
            // A full reassembly map must not cost the fake: without an entry
            // the flow simply cannot deduplicate its retransmissions.
            let retransmission = self
                .quic_flow(key, now)
                .is_some_and(|flow| flow.last_faked_pn == Some(initial.packet_number));
            if retransmission {
                return QuicOutcome::simple(QuicKind::Faked);
            }
            let outcome = Self::quic_decision(&config, &view, sni);
            if matches!(outcome.kind, QuicKind::Fakes(_)) {
                if let Some(flow) = self.quic_flows.get_mut(&key) {
                    flow.last_faked_pn = Some(initial.packet_number);
                }
            }
            return outcome;
        }
        // Chrome splits its ClientHello over several Initials, so the SNI is
        // often in a fragment that does not start at offset zero. Buffer the
        // fragments per flow and retry the name on every datagram.
        let Some(now) = self.clock_now() else {
            return QuicOutcome::simple(QuicKind::NoSni);
        };
        let key = view.flow_key();
        let Some(entry) = self.quic_flow(key, now) else {
            return QuicOutcome::simple(QuicKind::NoSni);
        };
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
        let mut outcome = Self::quic_decision(&config, &view, sni);
        // The name came from more than one datagram, whatever the allowlist
        // or the fake builder decide next.
        outcome.reassembled = true;
        if matches!(outcome.kind, QuicKind::Fakes(_)) {
            if let Some(flow) = self.quic_flows.get_mut(&key) {
                flow.last_faked_pn = Some(initial.packet_number);
            }
        }
        outcome
    }

    /// Returns the bounded reassembly entry for a flow, pruning expired ones.
    ///
    /// Returns `None` when the map is full of live flows. The reassembly branch
    /// then forwards the datagram without a fake; the direct-SNI branch still
    /// sends its own, because without an entry it has nothing to deduplicate
    /// against. Both are fail-open: the original is always delivered.
    fn quic_flow(&mut self, key: FlowKey, now: Duration) -> Option<&mut QuicReassembly> {
        if !self.quic_flows.contains_key(&key) && self.quic_flows.len() >= MAX_QUIC_FLOWS {
            let ttl = QUIC_FLOW_TTL;
            self.quic_flows
                .retain(|_, flow| now.saturating_sub(flow.last_seen) < ttl);
            if self.quic_flows.len() >= MAX_QUIC_FLOWS {
                return None;
            }
        }
        let entry = self
            .quic_flows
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
        if limit == 0 || payload_len == 0 || flags & TCP_FLAG_SYN != 0 {
            return false;
        }
        let Some(entry) = self.flows.get_or_create(*key, now) else {
            return false;
        };
        let counted = entry.observe_data_packet(payload_len);
        if counted <= limit {
            return false;
        }
        let settled = entry.is_classified()
            || self
                .direct_flows
                .get(key)
                .is_some_and(|sticky| sticky.until > now);
        if !settled || entry.has_pending_handshake() {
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
    /// InjectedReset и Throttled. Healthy бан не создаёт, а Intercepted —
    /// свойство IP, которое стратегию не банит.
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
        }
        if matches!(
            verdict,
            Verdict::TlsFailing | Verdict::InjectedReset | Verdict::Throttled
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
        if self.config.flow_capacity > 0
            && !self.direct_flows.contains_key(&key)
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

/// Извлекает bounded handshake-свидетельство из входящего TCP-пакета.
///
/// Разбирается только тип записи и тип handshake-сообщения: RST и начало
/// ServerHello. Тело, сертификаты и ключи не читаются. Любой другой пакет
/// (ACK, данные приложения, обрезанный заголовок) даёт None и остаётся
/// неизвестным direct-трафиком.
fn inbound_evidence(packet: &PacketView<'_>) -> Option<InboundEvidence> {
    let tcp = packet.tcp()?;
    if tcp.header.flags & TCP_FLAG_RST != 0 {
        return Some(InboundEvidence::Reset);
    }
    looks_like_server_hello(tcp.payload).then_some(InboundEvidence::ServerHello)
}

/// Возвращает true для начала открытого TLS alert.
///
/// Читается только префикс записи: тип содержимого 21, major-версия 3,
/// minor-версия не выше 4 (TLS 1.3 использует запись 3,3), корректная длина
/// тела 2 и уровень alert 1 или 2. Зашифрованный alert после ServerHello
/// сюда не попадает, и это ожидаемо.
fn is_tls_alert(payload: &[u8]) -> bool {
    const TLS_ALERT_BODY_LEN: usize = 2;
    const TLS_HEADER_LEN: usize = 5;
    if payload.len() < TLS_HEADER_LEN + TLS_ALERT_BODY_LEN
        || payload[0] != TLS_CONTENT_TYPE_ALERT
        || payload[1] != 3
        || payload[2] > 4
    {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if record_len != TLS_ALERT_BODY_LEN || payload.len() < TLS_HEADER_LEN + record_len {
        return false;
    }
    matches!(payload[TLS_HEADER_LEN], 1 | 2)
}

/// Возвращает true для клиентского fatal certificate-family alert.
///
/// Читается только открытый префикс записи: тип alert, major-версия 3,
/// уровень fatal (2) и описание bad_certificate (42), certificate_expired
/// (45), certificate_unknown (46) или unknown_ca (48). Остальные alert и
/// close_notify не считаются.
fn is_client_certificate_alert(payload: &[u8]) -> bool {
    const ALERT_PREFIX_LEN: usize = 7;
    const FATAL_LEVEL: u8 = 2;
    if payload.len() < ALERT_PREFIX_LEN
        || payload[0] != TLS_CONTENT_TYPE_ALERT
        || payload[1] != 3
        || payload[5] != FATAL_LEVEL
    {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    // Запись должна быть целиком в этом сегменте: первый фрагмент
    // разрезанной записи не должен выглядеть certificate alert.
    record_len >= 2
        && payload.len() >= TLS_RECORD_HEADER_LEN + record_len
        && matches!(payload[6], 42 | 45 | 46 | 48)
}

/// Проверяет начало TLS-записи с handshake-сообщением ServerHello.
///
/// Проверка намеренно ограничена префиксом: ServerHello может быть разрезан
/// на несколько TCP-сегментов, а тело для исхода не нужно. Случайный payload
/// должен совпасть с TLS content type, major version, ненулевой длиной записи
/// и типом ServerHello.
fn looks_like_server_hello(payload: &[u8]) -> bool {
    if payload.len() < SERVER_HELLO_PREFIX_LEN {
        return false;
    }
    if payload[0] != TLS_CONTENT_TYPE_HANDSHAKE || payload[1] != 3 {
        return false;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]);
    record_len >= 4 && payload[5] == HANDSHAKE_SERVER_HELLO
}

/// Делит только последний непрерывный фрагмент ClientHello.
///
/// Полная пересборка используется классификатором, но сюда не попадает: иначе
/// strategy.apply повторно отправил бы уже прошедшие TCP-сегменты. TLS payload
/// остаётся побайтово тем же, меняются только TCP-границы и sequence numbers.
fn split_final_tcp_fragment(packet: &PacketView<'_>, split_at: usize) -> Option<TransformPlan> {
    let tcp = packet.tcp()?;
    if tcp.header.flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0 {
        return None;
    }
    let payload = packet.tcp_payload()?;
    if split_at == 0 || split_at >= payload.len() {
        return None;
    }
    let seq_offset = u32::try_from(split_at).ok()?;
    let first = rebuild_tcp_payload(
        packet,
        tcp.header.seq,
        tcp.header.flags & !TCP_FLAG_PSH,
        &payload[..split_at],
        true,
    )?;
    let second = rebuild_tcp_payload(
        packet,
        tcp.header.seq.wrapping_add(seq_offset),
        tcp.header.flags,
        &payload[split_at..],
        false,
    )?;
    let address = *packet.addr();

    Some(TransformPlan {
        original: PacketRecord::new(packet.bytes(), address),
        outputs: vec![
            OutPacket {
                bytes: first,
                kind: OutPacketKind::Rewritten,
                address,
                impostor: address.impostor,
            },
            OutPacket {
                bytes: second,
                kind: OutPacketKind::Rewritten,
                address,
                impostor: address.impostor,
            },
        ],
        fake_packets: Vec::new(),
        seq_delta: 0,
    })
}

/// Копирует IPv4/TCP-заголовок и пересобирает один сегмент.
///
/// keep_options сохраняет область TCP-опций исходного пакета; для второго и
/// последующих кусков одного выпущенного потока опции снимаются (B11), чтобы
/// они не повторялись на каждом сегменте.
fn rebuild_tcp_payload(
    packet: &PacketView<'_>,
    seq: u32,
    flags: u8,
    payload: &[u8],
    keep_options: bool,
) -> Option<Vec<u8>> {
    let tcp = packet.tcp()?;
    let ip_header_len = usize::from(packet.ipv4().header_len);
    let full_header_len = usize::from(tcp.header.header_len);
    let tcp_header_len = if keep_options {
        full_header_len
    } else {
        TCP_MIN_HEADER_LEN
    };
    let total_len = u16::try_from(ip_header_len + tcp_header_len + payload.len()).ok()?;
    let tcp_start = ip_header_len;
    let tcp_end = tcp_start.checked_add(tcp_header_len)?;

    let mut rebuilt = Vec::with_capacity(usize::from(total_len));
    rebuilt.extend_from_slice(packet.bytes().get(..ip_header_len)?);
    rebuilt[2..4].copy_from_slice(&total_len.to_be_bytes());
    rebuilt.extend_from_slice(packet.bytes().get(tcp_start..tcp_end)?);
    if !keep_options {
        rebuilt[tcp_start + 12] = (rebuilt[tcp_start + 12] & 0x0f) | (5 << 4);
    }
    rebuilt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    rebuilt[tcp_start + 13] = flags;
    rebuilt[tcp_start + 16..tcp_start + 18].copy_from_slice(&[0, 0]);
    rebuilt.extend_from_slice(payload);

    fix_ipv4_checksum(&mut rebuilt).ok()?;
    fix_tcp_checksum(&mut rebuilt).ok()?;
    Some(rebuilt)
}

/// Строит выпуск удержанного ClientHello по готовым границам.
///
/// Split применяется только к первой TLS-записи: `expected_len` — её полная
/// длина. Байты сообщения не меняются: seq = origin + смещение,
/// ACK/window/flags копируются из захваченного пакета, содержащего первый байт
/// куска. TCP options остаются только на первом выданном сегменте; PSH — только
/// на последней выданной части и только если последний захваченный пакет его
/// нёс: при наличии хвоста это хвост, иначе последний кусок записи. Пустой
/// `boundaries` означает «не делить»: вся запись уходит одним куском (fake-шаг
/// без реального split). Группы разделены boundaries, каждая дополнительно
/// режется по MSS. Подделки fake-шага добавляются в план как есть.
/// Возвращает план и число байт неизменного хвоста (0, если хвоста нет).
fn held_release_plan(
    origin: u32,
    held: &HeldClientHello,
    expected_len: usize,
    release: HeldRelease<'_>,
) -> Option<(TransformPlan, usize)> {
    let HeldRelease {
        boundaries,
        disorder,
        seqovl,
        mss,
        fakes,
    } = release;
    let payload = held.payload.get(..expected_len)?;
    if mss == 0 || payload.is_empty() {
        return None;
    }
    let mut previous = 0_usize;
    for boundary in boundaries {
        if *boundary <= previous || *boundary >= payload.len() {
            return None;
        }
        previous = *boundary;
    }
    if boundaries
        .first()
        .is_some_and(|first| seqovl > 0 && *first < seqovl)
    {
        return None;
    }
    let last_flags = held.segments.last()?.flags;
    let has_tail = held.payload.len() > expected_len;

    let mut outputs = Vec::new();
    for (index, group_end) in boundaries
        .iter()
        .copied()
        .chain(std::iter::once(payload.len()))
        .enumerate()
    {
        let group_start = if index == 0 {
            0
        } else {
            boundaries[index - 1].checked_sub(seqovl)?
        };
        let mut position = group_start;
        while position < group_end {
            let piece_end = position.saturating_add(mss).min(group_end);
            let piece = payload.get(position..piece_end)?;
            if piece.is_empty() {
                return None;
            }
            let source = held.segments.iter().find(|segment| {
                position >= segment.offset && position < segment.offset.saturating_add(segment.len)
            })?;
            let view = PacketView::parse(&source.packet.bytes, &source.packet.addr).ok()?;
            let mut flags = source.flags & !TCP_FLAG_PSH;
            if piece_end == payload.len() && !has_tail && last_flags & TCP_FLAG_PSH != 0 {
                flags |= TCP_FLAG_PSH;
            }
            // Опции остаются на первом выданном сегменте. При disorder порядок
            // выдачи обратный, поэтому это последняя логическая часть.
            let keep_options = if disorder {
                piece_end == payload.len()
            } else {
                outputs.is_empty()
            };
            let seq = origin.wrapping_add(u32::try_from(position).ok()?);
            let bytes = rebuild_tcp_payload(&view, seq, flags, piece, keep_options)?;
            outputs.push(OutPacket {
                bytes,
                kind: OutPacketKind::Rewritten,
                address: source.packet.addr,
                impostor: source.packet.addr.impostor,
            });
            if outputs.len() > MAX_HELD_RELEASE_PIECES {
                return None;
            }
            position = piece_end;
        }
    }
    if disorder {
        outputs.reverse();
    }
    let tail_bytes = append_held_tail(held, origin, expected_len, &mut outputs)?;
    let original = held.segments.first()?.packet.clone();
    Some((
        TransformPlan {
            original,
            outputs,
            fake_packets: fakes,
            seq_delta: 0,
        },
        tail_bytes,
    ))
}

/// Возвращает подделки fake-шага для собранного ClientHello.
///
/// Синтетический пакет нужен только для синтетических сегментов: реальные
/// outputs профиля отбрасываются, потому что контракт требует собирать куски по
/// захваченным сегментам. Паника стратегии и неудачная сборка подделки —
/// fail-open (None).
fn held_fake_packets(
    strategy: &Strategy,
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
) -> Option<Vec<OutPacket>> {
    let packet = synthetic_held_packet(held, origin, expected_len)?;
    let view = PacketView::parse(&packet.bytes, &packet.addr).ok()?;
    let plan = catch_unwind(AssertUnwindSafe(|| strategy.apply(&view))).ok()?;
    if plan.fake_packets.is_empty() {
        return None;
    }
    Some(plan.fake_packets)
}

/// Возвращает границы реального split для собранной записи.
///
/// Отсутствие split-шага или инертная граница означают, что реальный пакет
/// уходит целым: на одиночном сегменте fake/composite в этом случае тоже не
/// делит ClientHello. Границы берутся из профиля, а не из outputs
/// синтетического пакета, чтобы куски собирались по захваченным заголовкам.
fn held_split_parameters(
    split: Option<&TlsRecordSplitProfile>,
    first: &[u8],
) -> (Vec<usize>, bool, usize) {
    let Some(split) = split else {
        return (Vec::new(), false, 0);
    };
    match split.boundaries(first) {
        Some(boundaries) => (boundaries, split.disorder(), split.seqovl()),
        None => (Vec::new(), false, 0),
    }
}

/// Строит синтетический пакет из заголовков первого удержанного сегмента и
/// первой TLS-записи.
///
/// Sequence number начинается с origin, flags и TCP options копируются из
/// первого сегмента. Пакет нужен только fake-шагу, чтобы получить подделки;
/// реальные куски собираются по захваченным сегментам. Хвост после записи сюда
/// не входит и добавляется отдельно.
fn synthetic_held_packet(
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
) -> Option<PacketRecord> {
    let first = held.segments.first()?;
    let view = PacketView::parse(&first.packet.bytes, &first.packet.addr).ok()?;
    let payload = held.payload.get(..expected_len)?;
    let bytes = rebuild_tcp_payload(&view, origin, first.flags, payload, true)?;
    Some(PacketRecord::new(bytes, first.packet.addr))
}

/// Добавляет неизменный хвост после первой TLS-записи.
///
/// Хвост (например, early data) не входит в ClientHello и не режется по
/// границам профиля: он уходит одной частью с seq = origin + expected_len,
/// flags последнего захваченного пакета и без TCP options; PSH остаётся только
/// здесь, когда хвост есть. Байты не меняются. Общий шаг приведения к MSS
/// (`limit_plan`) может разрезать длинный хвост на непрерывные куски с
/// сохранением sequence. Пустой хвост ничего не добавляет.
fn append_held_tail(
    held: &HeldClientHello,
    origin: u32,
    expected_len: usize,
    outputs: &mut Vec<OutPacket>,
) -> Option<usize> {
    let tail = held.payload.get(expected_len..)?;
    if tail.is_empty() {
        return Some(0);
    }
    let last = held.segments.last()?;
    let view = PacketView::parse(&last.packet.bytes, &last.packet.addr).ok()?;
    let seq = origin.wrapping_add(u32::try_from(expected_len).ok()?);
    let bytes = rebuild_tcp_payload(&view, seq, last.flags, tail, false)?;
    outputs.push(OutPacket {
        bytes,
        kind: OutPacketKind::Rewritten,
        address: last.packet.addr,
        impostor: last.packet.addr.impostor,
    });
    Some(tail.len())
}

/// Адрес, с которым output уходит на провод: флаг impostor задаёт output.
fn output_address(output: &OutPacket) -> PacketAddr {
    let mut address: PacketAddr = output.address;
    address.impostor = output.impostor;
    address
}

fn packet_from_output(output: &OutPacket) -> PacketRecord {
    PacketRecord::new(output.bytes.clone(), output_address(output))
}

/// Безопасная политика по умолчанию: весь трафик идёт direct.
pub struct DirectController;

impl Controller for DirectController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::InMemoryResolver;
    use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
    use adpi_model::{Decision, FlowKey, Protocol};
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr};

    #[derive(Default)]
    struct RecordingController {
        events: RefCell<Vec<AuditEvent>>,
        completes: usize,
    }

    impl Controller for RecordingController {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Direct
        }

        fn observe(&self, event: &AuditEvent) {
            self.events.borrow_mut().push(event.clone());
        }

        fn complete_flow(&mut self, _flow: &FlowKey) {
            self.completes += 1;
        }
    }

    #[path = "../../../../../tests/fixtures/generate.rs"]
    #[allow(dead_code)]
    mod generate;

    fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
        packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
        fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
        fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
        packet
    }

    fn handshake(packet: PacketRecord) -> (PacketRecord, PacketRecord) {
        let source_port = u16::from_be_bytes([packet.bytes[20], packet.bytes[21]]);
        let destination_port = u16::from_be_bytes([packet.bytes[22], packet.bytes[23]]);
        let seq = u32::from_be_bytes([
            packet.bytes[24],
            packet.bytes[25],
            packet.bytes[26],
            packet.bytes[27],
        ]);
        let mut syn = generate::tcp_packet(destination_port, seq.wrapping_sub(1), 0x02, b"");
        syn.bytes_mut()[20..22].copy_from_slice(&source_port.to_be_bytes());
        fix_ipv4_checksum(syn.bytes_mut()).expect("IPv4 checksum");
        fix_tcp_checksum(syn.bytes_mut()).expect("TCP checksum");
        (syn, packet)
    }

    fn tcp_payload_len(packet: &PacketRecord) -> usize {
        PacketView::parse(&packet.bytes, &packet.addr)
            .expect("output parses")
            .tcp_payload()
            .expect("output has a payload")
            .len()
    }

    fn inbound_packet(client_port: u16, server_port: u16, seq: u32, flags: u8) -> PacketRecord {
        let packet = generate::tcp_packet(server_port, seq, flags, b"");
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&server_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    fn key_with_client_port(port: u16) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            port,
            TLS_PORT,
            Protocol::Tcp,
        )
    }

    fn partial_tls_payload(record_len: u16, captured: usize) -> Vec<u8> {
        let mut payload = vec![0x16, 0x03, 0x01];
        payload.extend_from_slice(&record_len.to_be_bytes());
        payload.push(0x01);
        let handshake_len = record_len - 4;
        payload.extend_from_slice(&[0, (handshake_len >> 8) as u8, handshake_len as u8]);
        payload.resize(captured, 0);
        payload
    }

    type TestPipeline = Pipeline<
        FakePacketSource,
        FakePacketSink,
        FakeClock,
        FakeMetrics,
        InMemoryResolver,
        DirectController,
    >;

    fn empty_pipeline() -> TestPipeline {
        Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
    }

    fn seed_hold(
        pipeline: &mut TestPipeline,
        flow: FlowKey,
        packet: &PacketRecord,
        payload: &[u8],
        started: Duration,
    ) {
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, started);
        state.start_hold(packet, payload, 0x18, started);
        pipeline.segmented_client_hellos.insert(flow, state);
        pipeline.track_hold(flow, started);
    }

    /// Собирает удержание из готовых кусков payload и возвращает их пакеты.
    ///
    /// Первый кусок приходит без пакета, как в `begin_hold`; остальные — с
    /// непрерывным seq. Флаги задаются по сегментам: на реальном захвате PSH
    /// стоит только на последнем. Последний кусок обязан завершить первую
    /// TLS-запись.
    fn seed_reassembly(
        pipeline: &mut TestPipeline,
        flow: FlowKey,
        origin: u32,
        parts: &[&[u8]],
        flags: &[u8],
    ) -> Vec<PacketRecord> {
        assert_eq!(parts.len(), flags.len(), "one flag set per captured part");
        let mut state = SegmentedClientHello::new(origin, Duration::ZERO, Duration::ZERO);
        let mut packets = Vec::new();
        let mut seq = origin;
        for (index, part) in parts.iter().enumerate() {
            let packet = generate::tcp_packet(TLS_PORT, seq, flags[index], part);
            if index == 0 {
                let _ = state.observe(None, seq, part, flags[index], Duration::ZERO);
                state.start_hold(&packet, part, flags[index], Duration::ZERO);
            } else {
                let observed =
                    state.observe(Some(&packet), seq, part, flags[index], Duration::ZERO);
                if index + 1 == parts.len() {
                    assert_eq!(
                        observed,
                        SegmentedObserve::Complete,
                        "the last part must complete the first record"
                    );
                } else {
                    assert_eq!(
                        observed,
                        SegmentedObserve::Held,
                        "an intermediate part only extends the record"
                    );
                }
            }
            seq = seq.wrapping_add(u32::try_from(part.len()).expect("part fits in u32"));
            packets.push(packet);
        }
        pipeline.segmented_client_hellos.insert(flow, state);
        packets
    }

    /// Возвращает (seq, payload, flags, header_len) каждого выпущенного сегмента.
    fn release_segments(plan: &TransformPlan) -> Vec<(u32, Vec<u8>, u8, usize)> {
        plan.outputs
            .iter()
            .map(|output| {
                let view =
                    PacketView::parse(&output.bytes, &output.address).expect("release parses");
                let tcp = view.tcp().expect("release is a TCP segment");
                (
                    tcp.header.seq,
                    tcp.payload.to_vec(),
                    tcp.header.flags,
                    usize::from(tcp.header.header_len),
                )
            })
            .collect()
    }

    #[test]
    fn fake_profile_reassembled_client_hello_emits_fakes_and_split() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let cut = hello.len() / 2;
        let flow = key_with_client_port(40_001);
        let mut pipeline = empty_pipeline();
        let packets = seed_reassembly(
            &mut pipeline,
            flow,
            2,
            &[&hello[..cut], &hello[cut..]],
            &[0x10, 0x18],
        );

        for split_at in [0_usize, 40] {
            let repeats = 3_u8;
            let strategy = Strategy::fake_tls_full(
                StrategyId::new("fake"),
                adpi_model::DomainName::parse("decoy.example").expect("valid fake domain"),
                3,
                repeats,
                0,
                split_at,
            )
            .expect("valid fake TLS profile");
            let (plan, tail_bytes) = pipeline
                .held_release_plan(&flow, &strategy, DEFAULT_MSS)
                .expect("fake plan is available for a reassembled ClientHello");
            assert_eq!(tail_bytes, 0, "this reassembly has no tail");
            assert_eq!(
                plan.original.bytes(),
                packets[0].bytes(),
                "plan.original stays the first held segment"
            );
            assert_eq!(plan.fake_packets.len(), usize::from(repeats));
            for fake in &plan.fake_packets {
                assert!(fake.impostor, "fakes keep the impostor mark");
                assert_eq!(fake.kind, OutPacketKind::Fake);
                let view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
                let tcp = view.tcp().expect("fake is a TCP segment");
                adpi_packet::client_hello_info(tcp.payload).expect("fake is a ClientHello");
                let behind = u32::try_from(tcp.payload.len()).expect("fake length") + 1;
                assert_eq!(
                    tcp.header.seq,
                    2_u32.wrapping_sub(behind),
                    "the fake stays the same distance below origin as on one segment"
                );
            }

            let segments = release_segments(&plan);
            let wire: Vec<u8> = segments
                .iter()
                .flat_map(|(_, payload, _, _)| payload.clone())
                .collect();
            assert_eq!(wire, hello, "the real ClientHello is unchanged");
            assert_eq!(segments[0].0, 2, "released outputs start at origin");
            if split_at == 0 {
                assert_eq!(segments.len(), 1, "no split was requested");
                assert_eq!(
                    segments[0].2 & TCP_FLAG_PSH,
                    TCP_FLAG_PSH,
                    "PSH comes from the last captured segment"
                );
            } else {
                assert_eq!(segments.len(), 2);
                assert_eq!(segments[0].1.len(), 5 + split_at);
                assert_eq!(
                    segments[1].0,
                    2 + u32::try_from(5 + split_at).expect("split offset fits")
                );
                assert_eq!(
                    segments[0].2, 0x10,
                    "flags come from the captured segment, not the synthetic packet"
                );
                assert_eq!(
                    segments[0].2 & TCP_FLAG_PSH,
                    0,
                    "PSH is cleared on non-final pieces"
                );
                assert_eq!(segments[1].2, 0x18, "the final piece carries the PSH");
            }
        }
    }

    #[test]
    fn reassembled_tail_is_released_unchanged_after_the_record() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let record_len = hello.len();
        let tail = [0x17_u8, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let cut = record_len - 12;
        let mut second = hello[cut..].to_vec();
        second.extend_from_slice(&tail);
        let flow = key_with_client_port(40_002);
        let mut pipeline = empty_pipeline();
        let packets = seed_reassembly(
            &mut pipeline,
            flow,
            7,
            &[&hello[..cut], &second],
            &[0x10, 0x18],
        );

        let strategy = Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile");
        let (plan, tail_bytes) = pipeline
            .held_release_plan(&flow, &strategy, DEFAULT_MSS)
            .expect("split plan with a tail");
        assert_eq!(tail_bytes, tail.len(), "the plan carries the tail length");
        let parts = release_segments(&plan);
        assert_eq!(parts.len(), 3, "two pieces of the record plus the tail");
        assert_eq!(
            [parts[0].1.as_slice(), parts[1].1.as_slice()].concat(),
            hello,
            "split pieces equal the captured first record"
        );
        assert_eq!(
            parts[2].1,
            tail.to_vec(),
            "the tail is byte-identical and is not split by the profile"
        );
        assert_eq!(
            parts[2].0,
            7 + u32::try_from(record_len).expect("record length fits"),
            "the tail starts right after the first record"
        );
        assert_eq!(
            parts[1].2, 0x10,
            "the last record piece loses PSH when a tail follows"
        );
        assert_eq!(parts[1].2 & TCP_FLAG_PSH, 0);
        assert_eq!(
            parts[2].2, 0x18,
            "PSH stays only on the tail, the last emitted piece"
        );
        let tail_view = PacketView::parse(&plan.outputs[2].bytes, &plan.outputs[2].address)
            .expect("tail parses");
        let tail_tcp = tail_view.tcp().expect("tail is TCP");
        let last = PacketView::parse(&packets[1].bytes, &packets[1].addr).expect("captured part");
        assert_eq!(
            tail_tcp.header.flags,
            last.tcp().expect("captured segment").header.flags,
            "the tail copies the last captured segment flags"
        );
        assert_eq!(
            usize::from(tail_tcp.header.header_len),
            TCP_MIN_HEADER_LEN,
            "options stay on the first split output only"
        );
    }

    #[test]
    fn split_only_release_rebuilds_each_piece_from_its_captured_segment() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        assert!(hello.len() > 60);
        let cuts = [20_usize, 50];
        let parts = [
            hello[..cuts[0]].to_vec(),
            hello[cuts[0]..cuts[1]].to_vec(),
            hello[cuts[1]..].to_vec(),
        ];
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let flags = [0x10_u8, 0x10, 0x18];
        let flow = key_with_client_port(40_003);
        let mut pipeline = empty_pipeline();
        seed_reassembly(&mut pipeline, flow, 11, &slices, &flags);

        let strategies = [
            Strategy::tcp_split(StrategyId::new("tcp"), 30).expect("tcp split"),
            Strategy::tls_record_split(StrategyId::new("tls"), 24).expect("tls split"),
            Strategy::tls_record_split_positions(
                StrategyId::new("positions"),
                vec![adpi_strategies::TlsSplitPosition::MID_SLD],
            )
            .expect("semantic split"),
        ];
        for strategy in strategies {
            let (plan, tail_bytes) = pipeline
                .held_release_plan(&flow, &strategy, DEFAULT_MSS)
                .expect("split plan");
            assert_eq!(tail_bytes, 0, "this reassembly has no tail");
            let segments = release_segments(&plan);
            let wire: Vec<u8> = segments
                .iter()
                .flat_map(|(_, payload, _, _)| payload.clone())
                .collect();
            assert_eq!(wire, hello, "the record is released byte for byte");
            let mut position = 0_usize;
            for (index, (seq, payload, piece_flags, header_len)) in segments.iter().enumerate() {
                assert_eq!(
                    usize::try_from(seq.wrapping_sub(11)).expect("offset"),
                    position,
                    "sequence follows the captured stream"
                );
                assert_eq!(
                    payload.as_slice(),
                    &hello[position..position + payload.len()]
                );
                let source = cuts.iter().filter(|cut| position >= **cut).count();
                let mut expected = flags[source] & !TCP_FLAG_PSH;
                if index + 1 == segments.len() && flags[2] & TCP_FLAG_PSH != 0 {
                    expected |= TCP_FLAG_PSH;
                }
                assert_eq!(
                    *piece_flags, expected,
                    "piece {index} takes flags from the captured segment holding its first byte"
                );
                assert_eq!(*header_len, 20, "the fixture carries no TCP options");
                position += payload.len();
            }
            assert_eq!(position, hello.len());
            assert_eq!(
                segments.last().expect("non-empty plan").2 & TCP_FLAG_PSH,
                TCP_FLAG_PSH,
                "only the final piece carries PSH"
            );
        }
    }

    #[test]
    fn tail_longer_than_mss_is_segmented_with_contiguous_bytes_and_sequence() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let record_len = hello.len();
        let mut long_tail: Vec<u8> = (0..=255_u8).map(|byte| byte ^ 0x5a).collect();
        long_tail.extend_from_slice(&[0x11, 0x22, 0x33]);
        let cut = record_len - 10;
        let mut second = hello[cut..].to_vec();
        second.extend_from_slice(&long_tail);
        let flow = key_with_client_port(40_005);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            3,
            &[&hello[..cut], &second],
            &[0x10, 0x18],
        );

        let strategy = Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile");
        let (plan, tail_bytes) = pipeline
            .held_release_plan(&flow, &strategy, DEFAULT_MSS)
            .expect("split plan with a long tail");
        assert_eq!(tail_bytes, long_tail.len());
        // Тот же шаг MSS, что и в pipeline: длинный хвост режется штатно.
        let limited = limit_plan(plan, 64).expect("the tail fits the MSS plan cap");
        let segments = release_segments(&limited);
        let wire: Vec<u8> = segments
            .iter()
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        let expected = [hello.clone(), long_tail.clone()].concat();
        assert_eq!(wire, expected, "MSS segmentation keeps every byte in order");
        for (_, payload, _, _) in &segments {
            assert!(payload.len() <= 64, "every released piece fits the MSS");
        }
        for window in segments.windows(2) {
            assert_eq!(
                window[1].0,
                window[0]
                    .0
                    .wrapping_add(u32::try_from(window[0].1.len()).expect("length fits")),
                "sequence numbers stay contiguous"
            );
        }
        let tail_start = 3 + u32::try_from(record_len).expect("record length fits");
        let record_wire: Vec<u8> = segments
            .iter()
            .filter(|(seq, ..)| *seq < tail_start)
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        assert_eq!(record_wire, hello);
        let tail_wire: Vec<u8> = segments
            .iter()
            .filter(|(seq, ..)| *seq >= tail_start)
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        assert_eq!(tail_wire, long_tail);
        assert!(
            segments
                .windows(2)
                .all(|window| window[0].2 & TCP_FLAG_PSH == 0),
            "PSH stays only on the last emitted piece"
        );
        assert_eq!(
            segments.last().expect("non-empty plan").2 & TCP_FLAG_PSH,
            TCP_FLAG_PSH
        );
    }

    #[test]
    fn composite_fake_and_split_reassembled_client_hello_has_both_steps() {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let cut = hello.len() / 2;
        let flow = key_with_client_port(40_004);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            21,
            &[&hello[..cut], &hello[cut..]],
            &[0x10, 0x18],
        );

        let fake = adpi_strategies::FakeTlsProfile::with_split(
            adpi_model::DomainName::parse("decoy.example").expect("valid fake domain"),
            3,
            2,
            0,
            0,
        )
        .expect("fake step");
        let split = adpi_strategies::TlsRecordSplitProfile::new(24).expect("valid split profile");
        let composite = adpi_strategies::CompositeProfile::new(Some(fake), Some(split))
            .expect("composite profile");
        let strategy = Strategy::new(
            StrategyId::new("composite"),
            StrategyProfile::Composite(composite),
        );

        let (plan, tail_bytes) = pipeline
            .held_release_plan(&flow, &strategy, DEFAULT_MSS)
            .expect("composite plan");
        assert_eq!(tail_bytes, 0, "this reassembly has no tail");
        assert_eq!(plan.fake_packets.len(), 2);
        assert!(plan.fake_packets.iter().all(|fake| fake.impostor));
        let parts = release_segments(&plan);
        assert_eq!(parts.len(), 2, "the split step still fragments the record");
        let wire: Vec<u8> = parts
            .iter()
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        assert_eq!(wire, hello);
        assert_eq!(
            parts[0].2, 0x10,
            "piece flags come from the captured segments"
        );
        assert_eq!(parts[1].2, 0x18, "PSH stays on the final piece");
    }

    #[test]
    fn oldest_held_tie_breaks_by_flow_key() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
        let low_key = key_with_client_port(100);
        let high_key = key_with_client_port(200);
        let mut pipeline = empty_pipeline();
        seed_hold(&mut pipeline, high_key, &packet, b"x", Duration::ZERO);
        seed_hold(&mut pipeline, low_key, &packet, b"x", Duration::ZERO);

        assert_eq!(pipeline.oldest_held(), Some(low_key));
    }

    #[test]
    fn oldest_held_prefers_time_over_key() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
        let small_key = key_with_client_port(100);
        let large_key = key_with_client_port(200);
        let mut pipeline = empty_pipeline();
        seed_hold(
            &mut pipeline,
            small_key,
            &packet,
            b"x",
            Duration::from_millis(10),
        );
        seed_hold(&mut pipeline, large_key, &packet, b"x", Duration::ZERO);

        assert_eq!(
            pipeline.oldest_held(),
            Some(large_key),
            "first_held_at wins even when its key is larger"
        );
    }

    #[test]
    fn flush_expired_held_releases_holds_in_deadline_order() {
        let mut pipeline = empty_pipeline();
        let first = generate::tcp_packet(TLS_PORT, 1, 0x18, b"first");
        let middle = generate::tcp_packet(TLS_PORT, 1, 0x18, b"middle");
        let later = generate::tcp_packet(TLS_PORT, 1, 0x18, b"later");
        seed_hold(
            &mut pipeline,
            key_with_client_port(30_003),
            &later,
            b"later",
            Duration::from_millis(40),
        );
        seed_hold(
            &mut pipeline,
            key_with_client_port(30_001),
            &first,
            b"first",
            Duration::ZERO,
        );
        seed_hold(
            &mut pipeline,
            key_with_client_port(30_002),
            &middle,
            b"middle",
            Duration::from_millis(20),
        );
        assert!(pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 3);

        // Only the 60 ms deadline is due; the other two stay held.
        pipeline.flush_expired_held(Duration::from_millis(60));
        assert!(pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 2);
        assert_eq!(pipeline.pending_delivery.len(), 1);

        pipeline.flush_expired_held(Duration::from_millis(100));
        assert!(!pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 0);

        let queued: Vec<Vec<u8>> = pipeline
            .pending_delivery
            .iter()
            .map(|item| match item {
                PendingDelivery::Original { packet, .. } => packet.bytes.to_vec(),
                other => panic!("an expired hold must queue an original, got {other:?}"),
            })
            .collect();
        assert_eq!(
            queued,
            vec![
                first.bytes.to_vec(),
                middle.bytes.to_vec(),
                later.bytes.to_vec()
            ]
        );
    }

    #[test]
    fn stale_hold_deadlines_are_ignored() {
        let mut pipeline = empty_pipeline();
        let stale = generate::tcp_packet(TLS_PORT, 1, 0x18, b"stale");
        let live = generate::tcp_packet(TLS_PORT, 1, 0x18, b"live");
        let stale_key = key_with_client_port(40_001);
        let live_key = key_with_client_port(40_002);
        seed_hold(&mut pipeline, stale_key, &stale, b"stale", Duration::ZERO);
        seed_hold(
            &mut pipeline,
            live_key,
            &live,
            b"live",
            Duration::from_millis(20),
        );

        // The released hold leaves a deadline entry behind.
        assert!(pipeline.flush_held_flow(&stale_key));
        assert!(pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 1);
        pipeline.pending_delivery.clear();

        // An extended deadline supersedes the original entry for the live hold.
        pipeline
            .segmented_client_hellos
            .get_mut(&live_key)
            .expect("live hold")
            .held
            .as_mut()
            .expect("held flight")
            .started = Duration::from_millis(100);
        pipeline.note_hold_deadline(live_key, Duration::from_millis(160));

        // Both old entries are due at 80 ms, but neither belongs to a live hold.
        pipeline.flush_expired_held(Duration::from_millis(80));
        assert!(pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 1);
        assert!(pipeline.pending_delivery.is_empty());
        assert!(pipeline.segmented_client_hellos.contains_key(&live_key));

        pipeline.flush_expired_held(Duration::from_millis(160));
        assert!(!pipeline.has_held_flows());
        assert_eq!(pipeline.held_count, 0);
        assert_eq!(pipeline.pending_delivery.len(), 1);
        match pipeline.pending_delivery.front() {
            Some(PendingDelivery::Original { packet, .. }) => {
                assert_eq!(packet.bytes, live.bytes)
            }
            other => panic!("the live hold must be released once, got {other:?}"),
        }
    }

    #[test]
    fn append_respects_the_global_held_bytes_cap() {
        let first_payload = partial_tls_payload(5_000, 2_000);
        let second_payload = partial_tls_payload(5_000, 1_000);
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );

        // First flight for every flow: 100 * 2000 = 200000 bytes, under the cap.
        for index in 0..100u16 {
            let port = 45_000 + index;
            let base = 1_000 + u32::from(index) * 10_000;
            let syn = with_source_port(generate::tcp_packet(TLS_PORT, base, 0x02, b""), port);
            let first = with_source_port(
                generate::tcp_packet(TLS_PORT, base + 1, 0x18, &first_payload),
                port,
            );
            pipeline.process(syn).expect("SYN");
            assert_eq!(pipeline.process(first).expect("first"), PipelineStep::Held);
        }
        assert!(pipeline.held_bytes <= MAX_HELD_BYTES);

        // Second segments are appends: without eviction on append this reaches
        // 300000 bytes and the cap assertion below fails.
        for index in 0..100u16 {
            let port = 45_000 + index;
            let base = 1_000 + u32::from(index) * 10_000;
            let second = with_source_port(
                generate::tcp_packet(TLS_PORT, base + 1 + 2_000, 0x18, &second_payload),
                port,
            );
            assert_eq!(
                pipeline.process(second).expect("second"),
                PipelineStep::Held
            );
        }

        assert!(
            pipeline.held_bytes <= MAX_HELD_BYTES,
            "append must evict until the global cap holds, got {}",
            pipeline.held_bytes
        );
        assert!(
            !pipeline.pending_delivery.is_empty(),
            "an evicted flow is queued for fail-open delivery"
        );
        assert!(
            pipeline.segmented_client_hellos.len() < 100,
            "at least one flow was evicted"
        );
    }

    #[test]
    fn syn_with_fast_open_payload_is_not_held() {
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );
        let payload = partial_tls_payload(5_000, 100);
        let syn = generate::tcp_packet(TLS_PORT, 1_000, 0x02, &payload);

        let step = pipeline.process(syn).expect("SYN with payload");

        assert!(
            matches!(step, PipelineStep::Forwarded(_)),
            "a TFO SYN must not be held, got {step:?}"
        );
        assert!(
            pipeline.pending_delivery.is_empty(),
            "a TFO SYN must not enqueue held bytes"
        );
        assert_eq!(pipeline.held_bytes, 0);
        assert!(
            !pipeline.has_held_flows(),
            "a TFO SYN must not keep a held flight"
        );
        assert!(
            pipeline.segmented_client_hellos.is_empty(),
            "a TFO SYN must not create a tracked reassembly entry"
        );
    }

    #[test]
    fn mark_direct_flushes_a_held_flow_before_forgetting_it() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"held");
        let key = key_with_client_port(40_001);
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        state.start_hold(&packet, b"held", 0x18, Duration::ZERO);
        pipeline.held_bytes = 4;
        pipeline.segmented_client_hellos.insert(key, state);
        pipeline.track_hold(key, Duration::ZERO);

        pipeline.mark_direct(key, Some(2), Duration::ZERO);

        assert_eq!(pipeline.held_bytes, 0);
        assert!(!pipeline.segmented_client_hellos.contains_key(&key));
        match pipeline.pending_delivery.front() {
            Some(PendingDelivery::Original {
                packet: queued,
                flushed: false,
                fail_open: None,
            }) => assert_eq!(queued.bytes, packet.bytes),
            other => panic!("held packet must be queued, got {other:?}"),
        }
    }

    #[test]
    fn fail_open_flush_counts_only_after_fifo_delivery() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"held");
        let key = key_with_client_port(40_002);
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        state.start_hold(&packet, b"held", 0x18, Duration::ZERO);
        pipeline.held_bytes = 4;
        pipeline.segmented_client_hellos.insert(key, state);
        pipeline.track_hold(key, Duration::ZERO);

        assert!(pipeline.flush_held_flow_fail_open(&key, REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED));
        pipeline.count_fail_open_attempt(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED);

        assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
        assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
        assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);

        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(packet)
        );
        assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 1);
        assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
    }

    #[test]
    fn a_failing_sink_leaves_the_pending_output_at_the_head() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"queued");
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::failing_always(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        pipeline
            .pending_delivery
            .push_back(PendingDelivery::Original {
                packet: packet.clone(),
                flushed: false,
                fail_open: None,
            });

        let error = pipeline
            .run_next()
            .expect_err("the sink always fails on the pending output");

        assert!(matches!(error, PipelineError::Sink { .. }));
        assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
        assert_eq!(
            pipeline.pending_delivery.len(),
            1,
            "the failed output must stay queued for the next call"
        );
        match pipeline.pending_delivery.front() {
            Some(PendingDelivery::Original { packet: queued, .. }) => {
                assert_eq!(queued.bytes, packet.bytes)
            }
            other => panic!("the failed output must return to the head, got {other:?}"),
        }
    }

    #[test]
    fn abandon_pending_delivery_drops_the_queue_and_counts_it() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        for byte in [1u8, 2] {
            pipeline
                .pending_delivery
                .push_back(PendingDelivery::Original {
                    packet: PacketRecord::new(vec![byte], PacketAddr::outbound()),
                    flushed: false,
                    fail_open: None,
                });
        }

        assert_eq!(pipeline.abandon_pending_delivery(), 2);

        assert!(pipeline.pending_delivery.is_empty());
        assert_eq!(metrics.counter(METRIC_DELIVERY_DROPPED), 2);
        assert_eq!(
            pipeline.abandon_pending_delivery(),
            0,
            "an empty queue drops nothing"
        );
        assert_eq!(metrics.counter(METRIC_DELIVERY_DROPPED), 2);
    }

    #[test]
    fn global_cap_tie_breaks_by_flow_key() {
        let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );
        for port in [200u16, 100u16] {
            let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
            state.start_hold(&packet, b"x", 0x18, Duration::ZERO);
            pipeline
                .segmented_client_hellos
                .insert(key_with_client_port(port), state);
            pipeline.track_hold(key_with_client_port(port), Duration::ZERO);
        }
        pipeline.held_bytes = MAX_HELD_BYTES + 1;

        let current = key_with_client_port(300);
        assert!(pipeline.evict_held_over_cap(&current, Duration::ZERO));

        assert!(
            !pipeline
                .segmented_client_hellos
                .contains_key(&key_with_client_port(100)),
            "the smaller flow key wins the deterministic tie-break"
        );
        assert!(pipeline
            .segmented_client_hellos
            .contains_key(&key_with_client_port(200)));
        assert_eq!(pipeline.pending_delivery.len(), 1);
        assert_eq!(pipeline.held_bytes, MAX_HELD_BYTES);
    }

    #[test]
    fn a_same_id_swap_keeps_the_pinned_profile_and_new_flows_use_the_new_one() {
        use std::collections::BTreeMap;

        use crate::selection::{SelectionPolicy, SelectorController};

        fn config(split_at: usize, id: &StrategyId) -> PipelineConfig {
            PipelineConfig {
                strategies: vec![Strategy::tcp_split(id.clone(), split_at).expect("split profile")]
                    .into(),
                ..PipelineConfig::default()
            }
        }

        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let id = StrategyId::new("split");
        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![id.clone()]);

        let first = generate::http_get(generate::ALLOWED_HOST, 1);
        let (first_syn, first_input) = handshake(first);
        let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
            .expect("parse")
            .flow_key();

        // The same 5-tuple is reused after the swap to reach the pinned flow,
        // and a different source port represents a genuinely new flow.
        let pinned_retry = with_source_port(generate::http_get(generate::ALLOWED_HOST, 2), 51_515);
        let (pinned_syn, pinned_input) = handshake(pinned_retry);
        let new_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 10), 51_516);
        let (new_syn, new_input) = handshake(new_flow);

        let mut pipeline = Pipeline::new(
            config(1, &id),
            FakePacketSource::new([
                first_syn,
                first_input,
                pinned_syn,
                pinned_input,
                new_syn,
                new_input,
            ]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(SelectorController::new(
            SelectionPolicy::default(),
            candidates,
        ));

        assert!(matches!(
            pipeline.run_next().expect("first SYN"),
            PipelineStep::Forwarded(_)
        ));
        let step = pipeline.run_next().expect("first ClientHello");
        assert!(
            matches!(step, PipelineStep::Injected(_)),
            "unexpected step: {step:?}"
        );
        let sent = pipeline.sink().sent();
        assert_eq!(
            tcp_payload_len(&sent[sent.len() - 2]),
            1,
            "the old profile split at offset 1"
        );

        // Reach the pinned decision again without releasing the selector pin.
        // A same-id reconfiguration must not rewrite the captured strategy.
        pipeline.pending_handshakes.clear();
        pipeline.flows.remove(&first_flow);
        pipeline.replace_config(config(10, &id));

        assert!(matches!(
            pipeline.run_next().expect("pinned SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.run_next().expect("pinned ClientHello"),
            PipelineStep::Injected(_)
        ));
        let sent = pipeline.sink().sent();
        assert_eq!(
            tcp_payload_len(&sent[sent.len() - 2]),
            1,
            "the pinned flow must keep the old split offset"
        );
        assert!(
            pipeline.pinned_strategies.contains_key(&first_flow),
            "the exact old strategy is retained while the pin is active"
        );

        assert!(matches!(
            pipeline.run_next().expect("new SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.run_next().expect("new ClientHello"),
            PipelineStep::Injected(_)
        ));
        let sent = pipeline.sink().sent();
        assert_eq!(
            tcp_payload_len(&sent[sent.len() - 2]),
            10,
            "a new flow must use the new split offset"
        );

        pipeline.complete_handshake(&first_flow);
        assert!(
            !pipeline.pinned_strategies.contains_key(&first_flow),
            "handshake completion releases the pinned strategy snapshot"
        );
    }

    #[test]
    fn a_pinned_flow_keeps_its_old_strategy_arc_across_a_same_id_swap() {
        use std::collections::BTreeMap;

        use crate::selection::{SelectionPolicy, SelectorController};

        fn config(split_at: usize, id: &StrategyId) -> PipelineConfig {
            PipelineConfig {
                strategies: vec![Strategy::tcp_split(id.clone(), split_at).expect("split profile")]
                    .into(),
                ..PipelineConfig::default()
            }
        }

        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let id = StrategyId::new("split");
        let mut candidates = BTreeMap::new();
        candidates.insert(domain, vec![id.clone()]);

        let first = generate::http_get(generate::ALLOWED_HOST, 1);
        let (first_syn, first_input) = handshake(first);
        let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
            .expect("parse")
            .flow_key();

        let mut pipeline = Pipeline::new(
            config(1, &id),
            FakePacketSource::new([first_syn, first_input]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(SelectorController::new(
            SelectionPolicy::default(),
            candidates,
        ));

        assert!(matches!(
            pipeline.run_next().expect("SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.run_next().expect("ClientHello"),
            PipelineStep::Injected(_)
        ));

        let old = Arc::clone(
            pipeline
                .config
                .strategy(&id)
                .expect("the startup strategy is registered"),
        );
        let pinned = pipeline
            .pinned_strategies
            .get(&first_flow)
            .expect("the applied flow captured a pin");
        assert!(
            Arc::ptr_eq(pinned, &old),
            "the pin shares the registry profile instead of copying it"
        );

        pipeline.pending_handshakes.clear();
        pipeline.flows.remove(&first_flow);
        pipeline.replace_config(config(10, &id));

        let new = pipeline
            .config
            .strategy(&id)
            .expect("the swap installs the same id");
        assert!(
            !Arc::ptr_eq(&old, new),
            "the same-id swap installs a new profile object"
        );
        let pinned = pipeline
            .pinned_strategies
            .get(&first_flow)
            .expect("the pin survives the config swap");
        assert!(
            Arc::ptr_eq(pinned, &old),
            "the pinned flow still sees the old profile object"
        );
        assert_eq!(pinned.profile, old.profile);

        pipeline.complete_handshake(&first_flow);
        assert!(!pipeline.pinned_strategies.contains_key(&first_flow));
    }

    #[test]
    fn a_removed_strategy_is_retained_only_while_a_pin_references_it() {
        use std::collections::BTreeMap;

        use crate::selection::{SelectionPolicy, SelectorController};

        let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
        let split = StrategyId::new("split");
        let other = StrategyId::new("other");
        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![split.clone()]);

        let first = generate::http_get(generate::ALLOWED_HOST, 1);
        let (first_syn, first_input) = handshake(first);
        let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
            .expect("parse")
            .flow_key();
        let pinned_retry = generate::http_get(generate::ALLOWED_HOST, 2);
        let (pinned_syn, pinned_input) = handshake(pinned_retry);
        let new_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 10), 51_516);
        let (new_syn, new_input) = handshake(new_flow);
        let late_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 20), 51_517);
        let (late_syn, late_input) = handshake(late_flow);

        let initial = PipelineConfig {
            strategies: vec![Strategy::tcp_split(split.clone(), 1).expect("split profile")].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            initial,
            FakePacketSource::new([
                first_syn,
                first_input,
                pinned_syn,
                pinned_input,
                new_syn,
                new_input,
                late_syn,
                late_input,
            ]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(SelectorController::new(
            SelectionPolicy::default(),
            candidates,
        ));

        assert!(matches!(
            pipeline.run_next().expect("first SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(matches!(
            pipeline.run_next().expect("first ClientHello"),
            PipelineStep::Injected(_)
        ));

        pipeline.pending_handshakes.clear();
        pipeline.flows.remove(&first_flow);
        let replacement = PipelineConfig {
            strategies: vec![Strategy::tcp_split(other, 5).expect("other split profile")].into(),
            ..PipelineConfig::default()
        };
        pipeline.replace_config(replacement.clone());
        assert!(
            pipeline.config.strategy(&split).is_some(),
            "the removed strategy is retained while a pin references it"
        );
        pipeline.controller_mut().replace_policy(
            SelectionPolicy::default(),
            BTreeMap::new(),
            Duration::ZERO,
        );

        assert!(matches!(
            pipeline.run_next().expect("pinned SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(
            matches!(
                pipeline.run_next().expect("former pinned ClientHello"),
                PipelineStep::Forwarded(_)
            ),
            "removing every candidate evicts the domain and releases its pin"
        );

        assert!(matches!(
            pipeline.run_next().expect("new SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(
            matches!(
                pipeline.run_next().expect("new ClientHello"),
                PipelineStep::Forwarded(_)
            ),
            "a new flow with no candidates goes direct"
        );

        pipeline.complete_handshake(&first_flow);
        assert!(
            !pipeline.retained_strategies.contains(&split),
            "the retained-id bookkeeping is released with the last pin"
        );
        assert!(
            pipeline.config.strategy(&split).is_none(),
            "the registry entry is removed when the last pin completes"
        );

        // A selector that still returns the removed id now fails open direct:
        // the registry no longer contains a profile for it.
        let mut late_candidates = BTreeMap::new();
        late_candidates.insert(domain, vec![split]);
        pipeline.controller_mut().replace_policy(
            SelectionPolicy::default(),
            late_candidates,
            Duration::ZERO,
        );
        assert!(matches!(
            pipeline.run_next().expect("late SYN"),
            PipelineStep::Forwarded(_)
        ));
        assert!(
            matches!(
                pipeline.run_next().expect("late ClientHello"),
                PipelineStep::Forwarded(_)
            ),
            "a new flow cannot use a removed strategy that has no pin"
        );

        pipeline.replace_config(replacement);
        assert!(
            pipeline
                .config
                .strategy(&StrategyId::new("split"))
                .is_none(),
            "without a pin the removed strategy is no longer retained after a swap"
        );
    }

    #[test]
    fn replace_config_preserves_startup_flow_capacity_and_ttl() {
        let initial = PipelineConfig {
            flow_capacity: 8,
            flow_ttl: Duration::from_secs(30),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            initial,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );

        pipeline.replace_config(PipelineConfig {
            flow_capacity: 999,
            flow_ttl: Duration::from_secs(999),
            handshake_budget: Duration::from_millis(11),
            ..PipelineConfig::default()
        });

        assert_eq!(pipeline.config.flow_capacity, 8);
        assert_eq!(pipeline.config.flow_ttl, Duration::from_secs(30));
        assert_eq!(
            pipeline.config.handshake_budget,
            Duration::from_millis(11),
            "other runtime settings still update"
        );
    }

    #[test]
    fn a_panicking_passive_gate_keeps_the_flow_ttl() {
        #[derive(Default)]
        struct PanicGate {
            inner: RecordingController,
        }

        impl Controller for PanicGate {
            fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
                self.inner.decide(flow, domain)
            }

            fn observe(&self, event: &AuditEvent) {
                self.inner.observe(event);
            }

            fn passive_timeout_active(&self) -> bool {
                panic!("the passive gate must not unwind the packet thread")
            }
        }

        let config = PipelineConfig {
            flow_ttl: Duration::from_secs(120),
            handshake_outcome_timeout: Some(Duration::from_secs(10)),
            ..PipelineConfig::default()
        };
        let pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(PanicGate::default());

        assert_eq!(
            pipeline.observed_handshake_ttl(),
            Duration::from_secs(120),
            "a failed gate keeps the long deadline instead of failing traffic"
        );
    }

    #[test]
    fn transform_panic_handler_counts_and_audits() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(RecordingController::default());
        let flow = FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            51_515,
            443,
            Protocol::Tcp,
        );
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("split");
        let packet = PacketRecord::new(vec![0xde, 0xad, 0xbe, 0xef], PacketAddr::outbound());
        let expected = packet.clone();

        let result = pipeline.fail_open_direct(
            &flow,
            &domain,
            Some(&strategy),
            REASON_TRANSFORM_PANIC,
            packet,
        );

        assert_eq!(
            result.expect("fail-open forwards"),
            PipelineStep::Forwarded(expected)
        );
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM_PANIC), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
        assert_eq!(metrics.counter(METRIC_DIRECT), 1);
        assert_eq!(pipeline.controller().completes, 1);
        let events = pipeline.controller().events.borrow();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason.as_deref(), Some(REASON_TRANSFORM_PANIC));
        assert_eq!(events[0].strategy.as_ref(), Some(&strategy));
    }

    /// Clock, который паникует при первом обращении.
    struct PanicClock;

    impl Clock for PanicClock {
        fn now(&self) -> Duration {
            panic!("clock must not be read before the outcome metrics")
        }

        fn wall_clock_ms(&self) -> u64 {
            panic!("wall clock must not be read before the outcome metrics")
        }
    }

    /// Controller, который паникует на исходах handshake.
    struct PanicController;

    impl Controller for PanicController {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Direct
        }

        fn observe(&self, _event: &AuditEvent) {}

        fn record_success(
            &mut self,
            _flow: &FlowKey,
            _domain: &DomainName,
            _strategy: &StrategyId,
            _latency: Duration,
            _now: Duration,
        ) {
            panic!("controller success handler must not unwind the pipeline")
        }

        fn record_failure(
            &mut self,
            _flow: &FlowKey,
            _domain: &DomainName,
            _strategy: &StrategyId,
            _latency: Duration,
            _now: Duration,
        ) {
            panic!("controller failure handler must not unwind the pipeline")
        }
    }

    fn handshake_flow() -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            51_515,
            443,
            Protocol::Tcp,
        )
    }

    #[test]
    fn handshake_outcomes_are_counted_once_before_a_panicking_clock() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            PanicClock,
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = handshake_flow();
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("split");

        pipeline.record_success(&flow, &domain, &strategy, Duration::from_micros(1_200));
        pipeline.record_failure(&flow, &domain, &strategy, Duration::from_micros(3_400));

        assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
        assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
        assert_eq!(
            metrics.observations(),
            vec![
                (
                    HANDSHAKE_LATENCY_METRIC.to_owned(),
                    Duration::from_micros(1_200)
                ),
                (
                    HANDSHAKE_LATENCY_METRIC.to_owned(),
                    Duration::from_micros(3_400)
                ),
            ],
            "each outcome observes its latency exactly once, before the clock"
        );
        assert_eq!(
            metrics.counter(METRIC_CLOCK_ERRORS),
            2,
            "a panicking clock is still counted separately for each outcome"
        );
    }

    #[test]
    fn handshake_outcomes_are_counted_once_before_a_panicking_controller() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(PanicController);
        let flow = handshake_flow();
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("split");

        pipeline.record_success(&flow, &domain, &strategy, Duration::from_micros(800));
        pipeline.record_failure(&flow, &domain, &strategy, Duration::from_micros(2_100));

        assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
        assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
        assert_eq!(metrics.observations().len(), 2);
        assert_eq!(
            metrics.counter(METRIC_CLOCK_ERRORS),
            0,
            "the clock is healthy; only the controller panics"
        );
    }

    #[test]
    fn delivered_fail_open_counts_the_typed_adapter_metric() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = handshake_flow();
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("split");
        let packet = PacketRecord::new(vec![0xde, 0xad], PacketAddr::outbound());

        let result =
            pipeline.fail_open_direct(&flow, &domain, Some(&strategy), REASON_POLICY_PANIC, packet);

        assert!(matches!(result, Ok(PipelineStep::Forwarded(_))));
        assert_eq!(
            metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
            1,
            "the original was delivered, so adapter.fail_open counts it"
        );
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
    }

    #[test]
    fn failed_fail_open_keeps_the_attempt_counters_without_the_delivered_metric() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::failing_after(0),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = handshake_flow();
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("split");
        let packet = PacketRecord::new(vec![0xde, 0xad], PacketAddr::outbound());

        let result =
            pipeline.fail_open_direct(&flow, &domain, Some(&strategy), REASON_POLICY_PANIC, packet);

        assert!(result.is_err(), "the fallback original was not delivered");
        assert_eq!(
            metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
            0,
            "adapter.fail_open counts delivered fail-open only"
        );
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
        assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 1);
        assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    }

    #[test]
    fn tls_alert_detection_requires_a_complete_alert_record() {
        assert!(is_tls_alert(&[21, 3, 3, 0, 2, 2, 40]));
        assert!(is_tls_alert(&[21, 3, 4, 0, 2, 2, 40]));
        assert!(!is_tls_alert(&[21, 3]));
        assert!(!is_tls_alert(&[21, 3, 3, 0, 2, 2]));
        assert!(!is_tls_alert(&[22, 3, 3, 0, 2, 2, 40]));
        assert!(!is_tls_alert(&[21, 3, 3, 0, 4, 2, 40, 0]));
        assert!(!is_tls_alert(&[21, 3, 9, 0, 2, 2, 40]));
    }

    #[test]
    fn outbound_fin_while_pending_records_a_client_abort() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = key_with_client_port(41_000);
        pipeline.pending_handshakes.insert(
            flow,
            PendingHandshake::new(
                Duration::ZERO,
                crate::RuleKey::domain(
                    adpi_model::DomainName::parse("x.com").expect("valid domain"),
                ),
                StrategyId::new("tls_split"),
                true,
                None,
                crate::traits::FlowProbeOwnership::default(),
            ),
        );
        let fin = with_source_port(
            generate::tcp_packet(TLS_PORT, 5, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
            41_000,
        );
        pipeline.process(fin).expect("FIN forwards");
        assert_eq!(metrics.counter("detect.client_abort"), 1);
    }
    #[test]
    fn an_http_fin_is_not_a_client_abort() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = key_with_client_port(41_100);
        pipeline.pending_handshakes.insert(
            flow,
            PendingHandshake::new(
                Duration::ZERO,
                crate::RuleKey::domain(
                    adpi_model::DomainName::parse("example.com").expect("valid domain"),
                ),
                StrategyId::new("tls_split"),
                false,
                None,
                crate::traits::FlowProbeOwnership::default(),
            ),
        );
        let fin = with_source_port(
            generate::tcp_packet(TLS_PORT, 5, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
            41_100,
        );
        pipeline.process(fin).expect("FIN forwards");
        assert_eq!(
            metrics.counter("detect.client_abort"),
            0,
            "an HTTP pin is not a TLS handshake"
        );
    }

    #[test]
    fn an_http_request_is_not_recorded_as_a_client_hello() {
        struct ApplySplit;
        impl Controller for ApplySplit {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Apply(StrategyId::new("http_host_split"))
            }

            fn observe(&self, _event: &AuditEvent) {}
        }
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![
                Strategy::tcp_split(StrategyId::new("http_host_split"), 10).expect("profile")
            ]
            .into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplySplit);
        let client = 43_000_u16;
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let syn = with_source_port(generate::tcp_packet(HTTP_PORT, 10, 0x02, b""), client);
        let request_packet =
            with_source_port(generate::tcp_packet(HTTP_PORT, 11, 0x18, request), client);
        pipeline.process(syn).expect("SYN");
        pipeline.process(request_packet).expect("HTTP request");

        assert_eq!(
            metrics.counter("detect.hello"),
            0,
            "only a TLS ClientHello is a classification"
        );
    }

    #[test]
    fn client_abort_reaches_the_endpoint_after_classification() {
        struct ApplySplit;
        impl Controller for ApplySplit {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Apply(StrategyId::new("split"))
            }

            fn observe(&self, _event: &AuditEvent) {}
        }
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![
                Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile")
            ]
            .into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplySplit);
        let client = 43_100_u16;
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
        let hello_packet =
            with_source_port(generate::tcp_packet(TLS_PORT, 11, 0x18, &hello), client);
        pipeline.process(syn).expect("SYN");
        pipeline.process(hello_packet).expect("ClientHello");
        let fin = with_source_port(
            generate::tcp_packet(TLS_PORT, 12, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
            client,
        );
        pipeline.process(fin).expect("FIN");

        assert_eq!(metrics.counter("detect.client_abort"), 1);
        let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("domain"));
        let endpoint = pipeline
            .health()
            .endpoint(&rule, Ipv4Addr::new(198, 51, 100, 20))
            .expect("endpoint");
        assert_eq!(endpoint.client_abort, 1);
    }
    #[test]
    fn flushed_held_payload_makes_a_later_reset_established() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let client = 45_000_u16;
        let flow = key_with_client_port(client);
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
        pipeline.process(syn.clone()).expect("SYN");
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        state.start_hold(&syn, &hello[..32], 0x18, Duration::ZERO);
        pipeline.segmented_client_hellos.insert(flow, state);
        pipeline.track_hold(flow, Duration::ZERO);
        // FIN выталкивает удержанный payload в FIFO, не начиная новое
        // соединение: RST после такого флаша — уже не connect refusal.
        let fin = with_source_port(
            generate::tcp_packet(TLS_PORT, 20, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
            client,
        );
        pipeline.process(fin).expect("FIN interrupts the hold");
        assert!(pipeline
            .flows
            .lookup(&flow, Duration::ZERO)
            .is_some_and(|entry| entry.has_payload()));

        let reset = inbound_packet(client, generate::HTTPS_PORT, 21, 0x04);
        pipeline.process(reset).expect("RST");
        assert_eq!(metrics.counter("detect.connect_reset"), 0);
        assert_eq!(metrics.counter("detect.rst_unclassified"), 1);
    }
    #[test]
    fn a_syn_on_a_held_flow_still_resets_the_ledger_binding() {
        struct ApplySplit;
        impl Controller for ApplySplit {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Apply(StrategyId::new("split"))
            }

            fn observe(&self, _event: &AuditEvent) {}
        }
        let metrics = FakeMetrics::new();
        let config = PipelineConfig {
            strategies: vec![
                Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile")
            ]
            .into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(ApplySplit);
        let client = 41_101_u16;
        let flow = key_with_client_port(client);
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
        let hello_packet =
            with_source_port(generate::tcp_packet(TLS_PORT, 11, 0x18, &hello), client);
        pipeline.process(syn).expect("SYN");
        pipeline.process(hello_packet).expect("ClientHello");
        assert!(
            pipeline.health().has_hello(flow, Duration::ZERO),
            "the classified flow must be bound"
        );

        // A held ClientHello on the same flow makes the next SYN take the
        // interrupt_hold path before ordinary classification.
        let held = with_source_port(
            generate::tcp_packet(TLS_PORT, 20, 0x18, &hello[..32]),
            client,
        );
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        state.start_hold(&held, &hello[..32], 0x18, Duration::ZERO);
        pipeline.segmented_client_hellos.insert(flow, state);
        pipeline.track_hold(flow, Duration::ZERO);
        assert!(pipeline.flow_is_holding(&flow), "the hold must be active");
        let next_syn = with_source_port(generate::tcp_packet(TLS_PORT, 30, 0x02, b""), client);
        pipeline.process(next_syn).expect("SYN while holding");

        assert!(
            !pipeline.flow_is_holding(&flow),
            "the SYN must interrupt the seeded hold"
        );
        assert!(
            !pipeline.health().has_hello(flow, Duration::ZERO),
            "a new SYN must clear the previous connection binding"
        );
    }
    #[test]
    fn an_expired_pending_handshake_records_a_timeout() {
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig::default(),
            FakePacketSource::new(Vec::<PacketRecord>::new()),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        );
        let flow = key_with_client_port(41_001);
        pipeline.pending_handshakes.insert(
            flow,
            PendingHandshake::new(
                Duration::ZERO,
                crate::RuleKey::domain(
                    adpi_model::DomainName::parse("x.com").expect("valid domain"),
                ),
                StrategyId::new("tls_split"),
                true,
                None,
                crate::traits::FlowProbeOwnership::default(),
            ),
        );
        pipeline.prune_at(Duration::from_secs(1_000_000), true);
        assert_eq!(metrics.counter("detect.timeout"), 1);
    }
}
