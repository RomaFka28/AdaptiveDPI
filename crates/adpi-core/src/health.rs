//! Пассивный ledger наблюдений по `(правило, IPv4-адрес)`.
//!
//! Ledger собирает только то, что уже видно в захваченных пакетах: фазы TCP,
//! исходы TLS-handshake, TTL сервера и инъектора, байты после ClientHello.
//! Он не влияет на решения селектора, не генерирует трафик и не хранится на
//! диске: это фундамент для вердиктов и памяти следующего этапа.
//!
//! TTL-оценки нужны стратегии fake: верхняя граница TTL подделки — расстояние
//! до сервера, нижняя — расстояние до инжектора. Оценка строится по
//! наблюдённому TTL и предполагаемому начальному значению 64 или 128; это
//! именно оценка, а не измеренное число хопов.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_model::{FlowKey, StrategyId};

use crate::rules::RuleKey;

/// Ёмкость карты конечных точек по умолчанию.
pub const DEFAULT_ENDPOINT_CAPACITY: usize = 4_096;

/// Максимум IPv4-адресов одного правила в ledger.
pub const DEFAULT_ENDPOINTS_PER_DOMAIN: usize = 8;

/// TTL записи конечной точки по умолчанию.
pub const DEFAULT_ENDPOINT_TTL: Duration = Duration::from_secs(3_600);

/// Ёмкость карты подсказок по потокам (SYN-ACK TTL до классификации).
pub const DEFAULT_HINT_CAPACITY: usize = 4_096;

/// TTL подсказки потока по умолчанию.
///
/// Подсказка живёт от SYN до ClientHello и дальше, пока по потоку идут
/// наблюдения с полезной нагрузкой; 120 с совпадают с дефолтным pin TTL.
/// Исходящие ACK и пустые сегменты подсказку не продлевают. Байты потока,
/// простоявшего дольше этого срока, в endpoint не попадают; alert и reset
/// находят endpoint через 600-секундный признак классификации.
pub const DEFAULT_HINT_TTL: Duration = Duration::from_secs(120);

/// TTL записи TCP-фазы одного адреса.
pub const DEFAULT_TCP_TTL: Duration = Duration::from_secs(600);

/// Окно, за которое считаются SYN/SYN-ACK/connect-RST одного адреса.
///
/// Окно тумблинговое: отсчитывается от первого события после истечения
/// предыдущего и целиком сбрасывается по границе, а не скользит по событиям.
pub const DEFAULT_TCP_WINDOW: Duration = Duration::from_secs(60);

/// TCP-фаза адреса: тумблинговое окно до и во время классификации.
///
/// Домен на этом этапе ещё неизвестен, поэтому счётчики живут по IPv4 и не
/// переносятся в endpoint: иначе трафик разных доменов на общем CDN-адресе
/// смешивался бы. P2 читает окно по IP, чтобы снять вину со стратегии, когда
/// TCP сам не установился.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpPhaseHealth {
    /// Исходящие SYN.
    pub syn: u32,
    /// Входящие SYN-ACK.
    pub syn_ack: u32,
    /// RST до ClientHello.
    pub connect_reset: u32,
    /// Начало текущего окна.
    window_start: Duration,
    /// Время последнего наблюдения; служит TTL записи.
    last_seen: Duration,
}

impl TcpPhaseHealth {
    /// Сбрасывает счётчики, если окно истекло.
    fn refresh(&mut self, now: Duration) {
        if now.saturating_sub(self.window_start) >= DEFAULT_TCP_WINDOW {
            *self = Self {
                window_start: now,
                last_seen: now,
                ..Self::default()
            };
        } else {
            self.last_seen = now;
        }
    }
}
/// Оценка расстояния до сервера и до инжектора по наблюдённым TTL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TtlEstimate {
    /// Последний TTL пакета, пришедшего от сервера (SYN-ACK или ServerHello).
    pub server_ttl: Option<u8>,
    /// Последний TTL коррелированного RST после ClientHello.
    pub injector_ttl: Option<u8>,
    /// Оценка числа хопов до сервера.
    pub server_hops: Option<u8>,
    /// Оценка числа хопов до инжектора.
    pub injector_hops: Option<u8>,
    /// True, когда TTL инъекции не совпал с TTL сервера.
    pub rst_ttl_mismatch: bool,
}

/// Оценивает число хопов по наблюдённому TTL.
///
/// Начальный TTL принимается равным 64 или 128: меньшее значение укладывается
/// в 64, иначе в 128. Значения больше 128 не оцениваются. Оценка используется
/// только как граница диапазона для fake и не является измерением.
#[must_use]
pub fn hops_from_ttl(ttl: u8) -> Option<u8> {
    if ttl <= 64 {
        Some(64 - ttl)
    } else if ttl <= 128 {
        Some(128 - ttl)
    } else {
        None
    }
}

/// Счётчики и TTL-оценки одной конечной точки.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointHealth {
    /// ClientHello, для которого закреплена стратегия (pin).
    ///
    /// Direct-решения pin не создают, поэтому в endpoint не появляются.
    pub hello: u32,
    /// Входящие ServerHello.
    pub server_hello: u32,
    /// RST после ClientHello.
    pub rst: u32,
    /// Входящие TLS alert.
    pub alert: u32,
    /// Истёкшие ожидания ServerHello.
    pub timeout: u32,
    /// Исчерпанный бюджет ретрансмиссий.
    pub retransmit: u32,
    /// Поток закрыт клиентом до ответа сервера.
    pub client_abort: u32,
    /// Пакеты от сервера после ClientHello.
    pub packets_after_hello: u64,
    /// Все байты от сервера после ClientHello, включая handshake-записи.
    ///
    /// Это оценка объёма ответа для будущего throttle-вердикта, а не счётчик
    /// только прикладных данных.
    pub bytes_after_hello: u64,
    /// TTL-оценки конечной точки.
    pub ttl: TtlEstimate,
    /// Стратегия последнего классифицированного ClientHello.
    pub last_strategy: Option<StrategyId>,
    /// Время последнего наблюдения; служит TTL записи.
    last_seen: Duration,
}

/// Наблюдение, которое pipeline передаёт в ledger.
///
/// Событие несёт только уже разобранные поля захваченного пакета. Ни одно
/// событие не меняет план отправки и не задерживает reinject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpObservation {
    /// Исходящий SYN.
    Syn {
        /// Поток, к которому относится SYN.
        flow: FlowKey,
        /// Sequence SYN: повтор с тем же значением не начинает новое соединение.
        seq: u32,
    },
    /// Входящий SYN-ACK с TTL.
    SynAck {
        /// Поток, к которому относится SYN-ACK.
        flow: FlowKey,
        /// TTL входящего SYN-ACK; вход для оценки расстояния до сервера.
        ttl: u8,
    },
    /// Входящий RST до ClientHello.
    ConnectReset {
        /// Поток, к которому относится RST.
        flow: FlowKey,
        /// TTL входящего RST.
        ttl: u8,
    },
    /// Классифицированный ClientHello с ключом правила.
    Hello {
        /// Поток, к которому относится ClientHello.
        flow: FlowKey,
        /// Ключ правила, по которому выбрана стратегия.
        key: RuleKey,
        /// Стратегия, применённая к ClientHello.
        strategy: StrategyId,
    },
    /// Входящий ServerHello с TTL.
    ServerHello {
        /// Поток, к которому относится ServerHello.
        flow: FlowKey,
        /// TTL входящего ServerHello.
        ttl: u8,
    },
    /// Входящий RST после ClientHello с TTL.
    Reset {
        /// Поток, к которому относится RST.
        flow: FlowKey,
        /// TTL входящего RST; вход для оценки расстояния до инжектора.
        ttl: u8,
    },
    /// Входящий TLS alert с TTL.
    Alert {
        /// Поток, к которому относится alert.
        flow: FlowKey,
        /// TTL входящего alert.
        ttl: u8,
    },
    /// RST на установленном TCP-потоке без закреплённой стратегии.
    ///
    /// Это не отказ в соединении: данные уже уходили, поэтому событие не
    /// попадает в TCP-фазу адреса, чтобы не изображать блокировку TCP.
    RstUnclassified {
        /// Поток, на котором пришёл RST.
        flow: FlowKey,
    },
    /// Ожидание ServerHello истекло.
    Timeout {
        /// Поток, у которого истекло ожидание.
        flow: FlowKey,
        /// Правило, закреплённое за потоком: подсказка могла истечь к этому
        /// моменту, а исход всё равно относится к своей конечной точке.
        key: RuleKey,
    },
    /// Исчерпан бюджет ретрансмиссий ClientHello.
    Retransmit {
        /// Поток, исчерпавший бюджет.
        flow: FlowKey,
        /// Правило, закреплённое за потоком.
        key: RuleKey,
    },
    /// Клиент закрыл поток до ответа сервера.
    ClientAbort {
        /// Закрытый поток.
        flow: FlowKey,
    },
    /// Байты приложения от сервера после ClientHello.
    AppBytes {
        /// Поток, по которому пришли байты.
        flow: FlowKey,
        /// Число байт в этом пакете.
        bytes: usize,
    },
}

impl TcpObservation {
    /// Возвращает поток, к которому относится наблюдение.
    #[must_use]
    pub const fn flow(&self) -> &FlowKey {
        match self {
            Self::Syn { flow, .. }
            | Self::RstUnclassified { flow }
            | Self::SynAck { flow, .. }
            | Self::ConnectReset { flow, .. }
            | Self::Hello { flow, .. }
            | Self::ServerHello { flow, .. }
            | Self::Reset { flow, .. }
            | Self::Alert { flow, .. }
            | Self::Timeout { flow, .. }
            | Self::Retransmit { flow, .. }
            | Self::ClientAbort { flow }
            | Self::AppBytes { flow, .. } => flow,
        }
    }

    /// Возвращает каноническое имя счётчика наблюдения.
    ///
    /// У байтов после ClientHello глобального счётчика нет: они копятся в
    /// ledger по конечной точке, поэтому имя для них отсутствует.
    #[must_use]
    pub const fn counter_name(&self) -> Option<&'static str> {
        match self {
            Self::Syn { .. } => Some("detect.syn"),
            Self::RstUnclassified { .. } => Some("detect.rst_unclassified"),
            Self::SynAck { .. } => Some("detect.syn_ack"),
            Self::ConnectReset { .. } => Some("detect.connect_reset"),
            Self::Hello { .. } => Some("detect.hello"),
            Self::ServerHello { .. } => Some("detect.server_hello"),
            Self::Reset { .. } => Some("detect.rst_after_hello"),
            Self::Alert { .. } => Some("detect.alert"),
            Self::Timeout { .. } => Some("detect.timeout"),
            Self::Retransmit { .. } => Some("detect.retransmit"),
            Self::ClientAbort { .. } => Some("detect.client_abort"),
            Self::AppBytes { .. } => None,
        }
    }

    /// Возвращает величину приращения счётчика.
    ///
    /// Для [`TcpObservation::AppBytes`] это число байт, для остальных событий
    /// единица.
    #[must_use]
    pub fn counter_delta(&self) -> u64 {
        match self {
            Self::AppBytes { bytes, .. } => u64::try_from(*bytes).unwrap_or(u64::MAX),
            _ => 1,
        }
    }
}

/// TTL признака «поток классифицирован».
///
/// Дольше подсказки: поздний RST инжектора после timeout должен оставаться
/// инъекцией, а не отказом в соединении нового потока.
pub const DEFAULT_CLASSIFIED_TTL: Duration = Duration::from_secs(600);

/// Закреплённое за потоком правило после ClientHello.
#[derive(Clone, Debug)]
struct ClassifiedFlow {
    key: RuleKey,
    seen: Duration,
}

/// Подсказка потока: TTL SYN-ACK до того, как известен домен.
#[derive(Clone, Debug)]
struct Hint {
    last_seen: Duration,
    /// Sequence последнего исходящего SYN: повтор с тем же seq — ретрансмиссия.
    syn_seq: Option<u32>,
    synack_ttl: Option<u8>,
    endpoint: Option<(RuleKey, Ipv4Addr)>,
    /// Байты после ClientHello, ещё не перенесённые в endpoint.
    ///
    /// Хранятся в подсказке, чтобы входящий пакет не клонировал RuleKey на
    /// горячем пути; в endpoint переносятся на редком событии или в prune.
    bytes_after_hello: u64,
    /// Пакеты после ClientHello, ещё не перенесённые в endpoint.
    packets_after_hello: u64,
}

/// Ограниченный ledger наблюдений.
#[derive(Debug)]
pub struct HealthLedger {
    endpoints: HashMap<(RuleKey, Ipv4Addr), EndpointHealth>,
    domain_counts: HashMap<RuleKey, usize>,
    hints: HashMap<FlowKey, Hint>,
    classified: HashMap<FlowKey, ClassifiedFlow>,
    tcp: HashMap<Ipv4Addr, TcpPhaseHealth>,
    endpoint_capacity: usize,
    endpoints_per_domain: usize,
    endpoint_ttl: Duration,
    hint_capacity: usize,
    hint_ttl: Duration,
    tcp_ttl: Duration,
}

impl Default for HealthLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthLedger {
    /// Создаёт ledger со значениями по умолчанию.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_ENDPOINT_CAPACITY,
            DEFAULT_ENDPOINTS_PER_DOMAIN,
            DEFAULT_ENDPOINT_TTL,
            DEFAULT_HINT_CAPACITY,
            DEFAULT_HINT_TTL,
        )
    }

    /// Создаёт ledger с явными границами.
    #[must_use]
    pub fn with_limits(
        endpoint_capacity: usize,
        endpoints_per_domain: usize,
        endpoint_ttl: Duration,
        hint_capacity: usize,
        hint_ttl: Duration,
    ) -> Self {
        Self {
            endpoints: HashMap::new(),
            domain_counts: HashMap::new(),
            hints: HashMap::new(),
            classified: HashMap::new(),
            tcp: HashMap::new(),
            endpoint_capacity,
            endpoints_per_domain,
            endpoint_ttl,
            hint_capacity,
            hint_ttl,
            tcp_ttl: DEFAULT_TCP_TTL,
        }
    }

    /// Применяет одно наблюдение.
    ///
    /// Сложность O(1) в обычном случае; проход по карте выполняется только
    /// при вытеснении или истечении подсказки.
    pub fn observe(&mut self, observation: TcpObservation, now: Duration) {
        match observation {
            TcpObservation::Syn { flow, seq } => {
                // Повтор SYN с тем же seq — ретрансмиссия, а не новое
                // соединение: привязка и классификация сохраняются.
                let retransmit = self.hints.get(&flow).is_some_and(|hint| {
                    hint.syn_seq == Some(seq) && now.saturating_sub(hint.last_seen) < self.hint_ttl
                });
                if let Some(ip) = flow_ipv4(flow) {
                    let phase = self.tcp_mut(ip, now);
                    phase.refresh(now);
                    phase.syn = phase.syn.saturating_add(1);
                }
                if retransmit {
                    if let Some(hint) = self.hints.get_mut(&flow) {
                        hint.last_seen = now;
                    }
                } else {
                    self.flush_hint_bytes(flow, now);
                    self.classified.remove(&flow);
                    let hint = self.hint_mut(flow, now);
                    hint.last_seen = now;
                    hint.syn_seq = Some(seq);
                    hint.synack_ttl = None;
                    hint.endpoint = None;
                }
            }
            TcpObservation::SynAck { flow, ttl } => {
                if let Some(ip) = flow_ipv4(flow) {
                    let phase = self.tcp_mut(ip, now);
                    phase.refresh(now);
                    phase.syn_ack = phase.syn_ack.saturating_add(1);
                }
                let hint = self.hint_mut(flow, now);
                hint.last_seen = now;
                hint.synack_ttl = Some(ttl);
                if let Some(endpoint) = hint.endpoint.clone() {
                    let health = self.endpoint_mut(&endpoint, now);
                    update_server_ttl(health, ttl);
                }
            }
            TcpObservation::ConnectReset { flow, ttl: _ } => {
                // Отказ в соединении до ClientHello не относится ни к одной
                // классифицированной конечной точке: сначала отдаём байты
                // прежнему endpoint и считаем фазу по адресу, затем снимаем
                // привязку.
                if let Some(ip) = flow_ipv4(flow) {
                    let phase = self.tcp_mut(ip, now);
                    phase.refresh(now);
                    phase.connect_reset = phase.connect_reset.saturating_add(1);
                }
                self.flush_hint_bytes(flow, now);
                self.classified.remove(&flow);
                let hint = self.hint_mut(flow, now);
                hint.last_seen = now;
                hint.synack_ttl = None;
                hint.endpoint = None;
            }
            TcpObservation::Hello {
                flow,
                key,
                strategy,
            } => {
                let ip = match flow.dst_ip {
                    std::net::IpAddr::V4(ip) => ip,
                    std::net::IpAddr::V6(_) => return,
                };
                let endpoint = (key.clone(), ip);
                let previous = self.hints.get(&flow).and_then(|hint| hint.endpoint.clone());
                if previous.is_some_and(|previous| previous != endpoint) {
                    // Повторная классификация того же потока другим правилом не
                    // должна переносить байты на новый endpoint.
                    self.flush_hint_bytes(flow, now);
                }
                let synack_ttl = self.hint_mut(flow, now).synack_ttl;
                let health = self.endpoint_mut(&endpoint, now);
                health.hello = health.hello.saturating_add(1);
                health.last_strategy = Some(strategy);
                if let Some(ttl) = synack_ttl {
                    update_server_ttl(health, ttl);
                }
                let hint = self.hint_mut(flow, now);
                hint.last_seen = now;
                hint.endpoint = Some(endpoint);
                self.remember_classified(flow, &key, now);
            }
            TcpObservation::RstUnclassified { flow: _ } => {
                // Только глобальный счётчик: endpoint и TCP-фаза не меняются.
            }
            TcpObservation::ServerHello { flow, ttl } => {
                self.with_endpoint(flow, now, |health| {
                    health.server_hello = health.server_hello.saturating_add(1);
                    // SYN-ACK остаётся авторитетным: ServerHello заполняет TTL
                    // только если SYN-ACK не наблюдался.
                    if health.ttl.server_ttl.is_none() {
                        update_server_ttl(health, ttl);
                    }
                });
            }
            TcpObservation::Reset { flow, ttl } => {
                if self.hint_has_endpoint(flow, now) {
                    self.with_endpoint(flow, now, |health| apply_reset(health, ttl));
                } else if let Some(key) = self.classified_key(flow, now) {
                    self.endpoint_direct(&key, flow, now, |health| apply_reset(health, ttl));
                }
            }
            TcpObservation::Alert { flow, ttl: _ } => {
                if self.hint_has_endpoint(flow, now) {
                    self.with_endpoint(flow, now, |health| {
                        health.alert = health.alert.saturating_add(1);
                    });
                } else if let Some(key) = self.classified_key(flow, now) {
                    self.endpoint_direct(&key, flow, now, |health| {
                        health.alert = health.alert.saturating_add(1);
                    });
                }
            }
            TcpObservation::Timeout { flow, key } => {
                self.endpoint_direct(&key, flow, now, |health| {
                    health.timeout = health.timeout.saturating_add(1);
                });
            }
            TcpObservation::Retransmit { flow, key } => {
                self.endpoint_direct(&key, flow, now, |health| {
                    health.retransmit = health.retransmit.saturating_add(1);
                });
            }
            TcpObservation::ClientAbort { flow } => {
                self.with_endpoint(flow, now, |health| {
                    health.client_abort = health.client_abort.saturating_add(1);
                });
            }
            TcpObservation::AppBytes { flow, bytes } => {
                if let Some(hint) = self.live_hint_mut(flow, now) {
                    hint.packets_after_hello = hint.packets_after_hello.saturating_add(1);
                    hint.bytes_after_hello = hint
                        .bytes_after_hello
                        .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
                    hint.last_seen = now;
                }
            }
        }
    }

    /// Обновляет endpoint по ключу правила и адресу потока.
    ///
    /// Нужен исходам, которые приходят после истечения подсказки: key уже
    /// закреплён за потоком, поэтому терять исход нельзя.
    fn endpoint_direct<F: FnOnce(&mut EndpointHealth)>(
        &mut self,
        key: &RuleKey,
        flow: FlowKey,
        now: Duration,
        update: F,
    ) {
        let Some(ip) = flow_ipv4(flow) else {
            return;
        };
        let health = self.endpoint_mut(&(key.clone(), ip), now);
        update(health);
    }

    /// Возвращает тумблинговое окно TCP-фазы адреса.
    #[must_use]
    pub fn tcp_phase(&self, ip: Ipv4Addr, now: Duration) -> Option<TcpPhaseHealth> {
        self.tcp
            .get(&ip)
            .filter(|phase| {
                now.saturating_sub(phase.window_start) < DEFAULT_TCP_WINDOW
                    && now.saturating_sub(phase.last_seen) < self.tcp_ttl
            })
            .copied()
    }

    /// Возвращает true, когда по потоку уже был классифицированный ClientHello.
    ///
    /// Нужен pipeline'у, чтобы отличить RST инжектора после ClientHello от
    /// отказа в соединении даже тогда, когда pin уже снят по timeout.
    #[must_use]
    pub fn has_hello(&self, flow: FlowKey, now: Duration) -> bool {
        self.classified
            .get(&flow)
            .is_some_and(|classified| now.saturating_sub(classified.seen) < DEFAULT_CLASSIFIED_TTL)
    }

    /// Возвращает запись конечной точки.
    #[must_use]
    pub fn endpoint(&self, key: &RuleKey, ip: Ipv4Addr) -> Option<&EndpointHealth> {
        self.endpoints.get(&(key.clone(), ip))
    }

    /// Возвращает оценку числа хопов до сервера для потока или конечной точки.
    ///
    /// Сначала проверяет `synack_ttl` из подсказки потока, чтобы первый поток
    /// получил оценку до `TcpObservation::Hello`, а затем обращается к
    /// накопленной оценке конечной точки.
    #[must_use]
    pub fn server_hops_for(&self, flow: &FlowKey, key: &RuleKey, ip: Ipv4Addr) -> Option<u8> {
        self.hints
            .get(flow)
            .and_then(|hint| hint.synack_ttl)
            .and_then(hops_from_ttl)
            .or_else(|| {
                self.endpoint(key, ip)
                    .and_then(|health| health.ttl.server_hops)
            })
    }

    /// Возвращает оценку числа хопов до инжектора/DPI для конечной точки.
    #[must_use]
    pub fn injector_hops_for(&self, _flow: &FlowKey, key: &RuleKey, ip: Ipv4Addr) -> Option<u8> {
        self.endpoint(key, ip)
            .and_then(|health| health.ttl.injector_hops)
    }

    /// Возвращает число записей в ledger.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Возвращает true, если ledger пуст.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Отвязывает старые потоки от узлов, сохраняя уже принятые байты.
    pub(crate) fn cancel_pending_observations(&mut self, now: Option<Duration>) {
        if let Some(now) = now {
            self.flush_pending_bytes(now);
        }
        self.hints.clear();
        self.classified.clear();
    }

    fn flush_pending_bytes(&mut self, now: Duration) {
        // Сначала переносим байты, накопленные в живых подсказках: иначе prune
        // терял бы счётчик объёма ответа для потоков без редких событий.
        let ready: Vec<(FlowKey, (RuleKey, Ipv4Addr), u64, u64)> = self
            .hints
            .iter()
            .filter(|(_, hint)| hint.bytes_after_hello > 0 || hint.packets_after_hello > 0)
            .filter_map(|(flow, hint)| {
                hint.endpoint.clone().map(|endpoint| {
                    (
                        *flow,
                        endpoint,
                        hint.bytes_after_hello,
                        hint.packets_after_hello,
                    )
                })
            })
            .collect();
        for (flow, endpoint, bytes, packets) in ready {
            if let Some(hint) = self.hints.get_mut(&flow) {
                hint.bytes_after_hello = 0;
                hint.packets_after_hello = 0;
            }
            let health = self.endpoint_mut(&endpoint, now);
            health.bytes_after_hello = health.bytes_after_hello.saturating_add(bytes);
            health.packets_after_hello = health.packets_after_hello.saturating_add(packets);
        }
    }

    /// Удаляет записи старше своих TTL.
    pub fn prune(&mut self, now: Duration) {
        self.flush_pending_bytes(now);
        let tcp_ttl = self.tcp_ttl;
        self.tcp
            .retain(|_, phase| now.saturating_sub(phase.last_seen) < tcp_ttl);
        let endpoint_ttl = self.endpoint_ttl;
        let domain_counts = &mut self.domain_counts;
        self.endpoints.retain(|(rule, _), health| {
            let keep = now.saturating_sub(health.last_seen) < endpoint_ttl;
            if !keep {
                Self::decrement_domain_count(domain_counts, rule);
            }
            keep
        });
        let hint_ttl = self.hint_ttl;
        self.hints
            .retain(|_, hint| now.saturating_sub(hint.last_seen) < hint_ttl);
        let classified_ttl = DEFAULT_CLASSIFIED_TTL;
        self.classified
            .retain(|_, flow| now.saturating_sub(flow.seen) < classified_ttl);
    }

    /// Запоминает правило классифицированного потока.
    fn remember_classified(&mut self, flow: FlowKey, key: &RuleKey, now: Duration) {
        if !self.classified.contains_key(&flow) && self.classified.len() >= self.hint_capacity {
            let oldest = self
                .classified
                .iter()
                .min_by_key(|(_, flow)| flow.seen)
                .map(|(flow, _)| *flow);
            if let Some(flow) = oldest {
                self.classified.remove(&flow);
            }
        }
        self.classified.insert(
            flow,
            ClassifiedFlow {
                key: key.clone(),
                seen: now,
            },
        );
    }

    /// Возвращает правило потока, если ClientHello был недавно.
    fn classified_key(&self, flow: FlowKey, now: Duration) -> Option<RuleKey> {
        self.classified
            .get(&flow)
            .filter(|classified| now.saturating_sub(classified.seen) < DEFAULT_CLASSIFIED_TTL)
            .map(|classified| classified.key.clone())
    }

    /// Возвращает true, когда подсказка потока жива и привязана к endpoint.
    fn hint_has_endpoint(&self, flow: FlowKey, now: Duration) -> bool {
        self.hints.get(&flow).is_some_and(|hint| {
            hint.endpoint.is_some() && now.saturating_sub(hint.last_seen) < self.hint_ttl
        })
    }

    /// Возвращает живую подсказку потока без клонирования ключа правила.
    fn live_hint_mut(&mut self, flow: FlowKey, now: Duration) -> Option<&mut Hint> {
        let stale = self
            .hints
            .get(&flow)
            .is_some_and(|hint| now.saturating_sub(hint.last_seen) >= self.hint_ttl);
        if stale {
            self.remove_hint(flow, now);
            return None;
        }
        let hint = self.hints.get_mut(&flow)?;
        hint.endpoint.as_ref()?;
        hint.last_seen = now;
        Some(hint)
    }

    /// Снимает подсказку, перенося её байты и пакеты в endpoint.
    fn remove_hint(&mut self, flow: FlowKey, now: Duration) {
        if let Some(hint) = self.hints.remove(&flow) {
            if hint.bytes_after_hello > 0 || hint.packets_after_hello > 0 {
                if let Some(endpoint) = hint.endpoint {
                    let health = self.endpoint_mut(&endpoint, now);
                    health.bytes_after_hello = health
                        .bytes_after_hello
                        .saturating_add(hint.bytes_after_hello);
                    health.packets_after_hello = health
                        .packets_after_hello
                        .saturating_add(hint.packets_after_hello);
                }
            }
        }
    }

    /// Забирает у подсказки endpoint, байты и пакеты без проверки TTL.
    fn drain_hint_bytes(&mut self, flow: FlowKey) -> Option<((RuleKey, Ipv4Addr), u64, u64)> {
        let hint = self.hints.get_mut(&flow)?;
        let endpoint = hint.endpoint.clone()?;
        let bytes = std::mem::take(&mut hint.bytes_after_hello);
        let packets = std::mem::take(&mut hint.packets_after_hello);
        Some((endpoint, bytes, packets))
    }

    /// Переносит накопленное в endpoint перед сменой привязки потока.
    fn flush_hint_bytes(&mut self, flow: FlowKey, now: Duration) {
        if let Some((endpoint, bytes, packets)) = self.drain_hint_bytes(flow) {
            if bytes > 0 || packets > 0 {
                let health = self.endpoint_mut(&endpoint, now);
                health.bytes_after_hello = health.bytes_after_hello.saturating_add(bytes);
                health.packets_after_hello = health.packets_after_hello.saturating_add(packets);
            }
        }
    }

    /// Возвращает endpoint и переносит накопленное подсказки.
    fn endpoint_and_bytes(
        &mut self,
        flow: FlowKey,
        now: Duration,
    ) -> Option<((RuleKey, Ipv4Addr), u64, u64)> {
        let hint = self.live_hint_mut(flow, now)?;
        let endpoint = hint.endpoint.clone()?;
        let bytes = std::mem::take(&mut hint.bytes_after_hello);
        let packets = std::mem::take(&mut hint.packets_after_hello);
        Some((endpoint, bytes, packets))
    }

    fn with_endpoint<F: FnOnce(&mut EndpointHealth)>(
        &mut self,
        flow: FlowKey,
        now: Duration,
        update: F,
    ) {
        let Some((endpoint, bytes, packets)) = self.endpoint_and_bytes(flow, now) else {
            return;
        };
        let health = self.endpoint_mut(&endpoint, now);
        health.bytes_after_hello = health.bytes_after_hello.saturating_add(bytes);
        health.packets_after_hello = health.packets_after_hello.saturating_add(packets);
        update(health);
    }

    fn hint_mut(&mut self, flow: FlowKey, now: Duration) -> &mut Hint {
        let hint_ttl = self.hint_ttl;
        let stale = self
            .hints
            .get(&flow)
            .is_some_and(|hint| now.saturating_sub(hint.last_seen) >= hint_ttl);
        if stale {
            self.remove_hint(flow, now);
        }
        if !self.hints.contains_key(&flow) && self.hints.len() >= self.hint_capacity {
            self.evict_oldest_hint(now);
        }
        self.hints.entry(flow).or_insert(Hint {
            last_seen: now,
            syn_seq: None,
            synack_ttl: None,
            endpoint: None,
            bytes_after_hello: 0,
            packets_after_hello: 0,
        })
    }

    fn evict_oldest_hint(&mut self, now: Duration) {
        let oldest = self
            .hints
            .iter()
            .min_by_key(|(_, hint)| hint.last_seen)
            .map(|(flow, _)| *flow);
        if let Some(flow) = oldest {
            self.remove_hint(flow, now);
        }
    }

    fn tcp_mut(&mut self, ip: Ipv4Addr, now: Duration) -> &mut TcpPhaseHealth {
        if !self.tcp.contains_key(&ip) && self.tcp.len() >= self.endpoint_capacity {
            let oldest = self
                .tcp
                .iter()
                .min_by_key(|(_, phase)| phase.last_seen)
                .map(|(ip, _)| *ip);
            if let Some(ip) = oldest {
                self.tcp.remove(&ip);
            }
        }
        let phase = self.tcp.entry(ip).or_default();
        phase.last_seen = now;
        phase
    }

    fn endpoint_mut(
        &mut self,
        endpoint: &(RuleKey, Ipv4Addr),
        now: Duration,
    ) -> &mut EndpointHealth {
        if !self.endpoints.contains_key(endpoint) {
            let domain_count = self.domain_counts.get(&endpoint.0).copied().unwrap_or(0);
            if domain_count >= self.endpoints_per_domain {
                self.evict_oldest_endpoint_of(&endpoint.0);
            }
            if self.endpoints.len() >= self.endpoint_capacity {
                self.evict_oldest_endpoint();
            }
            *self.domain_counts.entry(endpoint.0.clone()).or_insert(0) += 1;
        }
        let health = self.endpoints.entry(endpoint.clone()).or_default();
        health.touch(now);
        health
    }

    fn evict_oldest_endpoint(&mut self) {
        let oldest = self
            .endpoints
            .iter()
            .min_by_key(|(_, health)| health.last_seen)
            .map(|(key, _)| key.clone());
        if let Some(key) = oldest {
            self.remove_endpoint(&key);
        }
    }

    fn evict_oldest_endpoint_of(&mut self, key: &RuleKey) {
        let oldest = self
            .endpoints
            .iter()
            .filter(|(endpoint_key, _)| endpoint_key.0 == *key)
            .min_by_key(|(_, health)| health.last_seen)
            .map(|(endpoint_key, _)| endpoint_key.clone());
        if let Some(endpoint) = oldest {
            self.remove_endpoint(&endpoint);
        }
    }

    fn remove_endpoint(&mut self, endpoint: &(RuleKey, Ipv4Addr)) {
        if self.endpoints.remove(endpoint).is_some() {
            Self::decrement_domain_count(&mut self.domain_counts, &endpoint.0);
        }
    }

    fn decrement_domain_count(domain_counts: &mut HashMap<RuleKey, usize>, rule: &RuleKey) {
        if let Some(count) = domain_counts.get_mut(rule) {
            if *count <= 1 {
                domain_counts.remove(rule);
            } else {
                *count -= 1;
            }
        }
    }
}

fn apply_reset(health: &mut EndpointHealth, ttl: u8) {
    health.rst = health.rst.saturating_add(1);
    health.ttl.injector_ttl = Some(ttl);
    health.ttl.injector_hops = hops_from_ttl(ttl);
    health.ttl.rst_ttl_mismatch = health.ttl.server_ttl.is_some_and(|server| server != ttl);
}

fn flow_ipv4(flow: FlowKey) -> Option<Ipv4Addr> {
    match flow.dst_ip {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    }
}

fn update_server_ttl(health: &mut EndpointHealth, ttl: u8) {
    health.ttl.server_ttl = Some(ttl);
    health.ttl.server_hops = hops_from_ttl(ttl);
    health.ttl.rst_ttl_mismatch = match (health.ttl.server_ttl, health.ttl.injector_ttl) {
        (Some(server), Some(injector)) => server != injector,
        _ => false,
    };
}

impl EndpointHealth {
    fn touch(&mut self, now: Duration) {
        self.last_seen = now;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use adpi_model::Protocol;

    fn flow(src_port: u16, dst_ip: Ipv4Addr) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(dst_ip),
            src_port,
            443,
            Protocol::Tcp,
        )
    }

    fn domain_key(name: &str) -> RuleKey {
        RuleKey::domain(adpi_model::DomainName::parse(name).expect("valid domain"))
    }

    fn strategy(name: &str) -> StrategyId {
        StrategyId::new(name)
    }

    fn hello(ledger: &mut HealthLedger, flow: FlowKey, key: RuleKey, now: Duration) {
        ledger.observe(
            TcpObservation::Hello {
                flow,
                key,
                strategy: strategy("tls_fake_sni"),
            },
            now,
        );
    }

    #[test]
    fn synack_ttl_reaches_the_endpoint_through_the_hint() {
        let mut ledger = HealthLedger::new();
        let f = flow(4000, Ipv4Addr::new(203, 0, 113, 7));
        let key = domain_key("x.com");
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(20),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_millis(40));

        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 7))
            .expect("endpoint");
        assert_eq!(endpoint.hello, 1);
        let phase = ledger
            .tcp_phase(Ipv4Addr::new(203, 0, 113, 7), Duration::from_millis(40))
            .expect("phase");
        assert_eq!(phase.syn_ack, 1);
        assert_eq!(endpoint.ttl.server_ttl, Some(59));
        assert_eq!(endpoint.ttl.server_hops, Some(5));
    }

    #[test]
    fn later_synack_updates_an_existing_endpoint() {
        let mut ledger = HealthLedger::new();
        let f = flow(4000, Ipv4Addr::new(203, 0, 113, 8));
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::from_millis(10));
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 120 },
            Duration::from_millis(20),
        );
        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 8))
            .expect("endpoint");
        let phase = ledger
            .tcp_phase(Ipv4Addr::new(203, 0, 113, 8), Duration::from_millis(20))
            .expect("phase");
        assert_eq!(phase.syn_ack, 1);
        assert_eq!(endpoint.ttl.server_hops, Some(8));
    }

    #[test]
    fn reset_ttl_marks_an_injection_mismatch() {
        let mut ledger = HealthLedger::new();
        let f = flow(4001, Ipv4Addr::new(203, 0, 113, 9));
        let key = domain_key("discord.com");
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(10),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_millis(20));
        ledger.observe(
            TcpObservation::Reset { flow: f, ttl: 64 },
            Duration::from_millis(30),
        );

        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 9))
            .expect("endpoint");
        assert_eq!(endpoint.rst, 1);
        assert_eq!(endpoint.ttl.injector_ttl, Some(64));
        assert_eq!(endpoint.ttl.injector_hops, Some(0));
        assert!(endpoint.ttl.rst_ttl_mismatch);
    }

    #[test]
    fn application_bytes_accumulate_after_hello() {
        let mut ledger = HealthLedger::new();
        let f = flow(4002, Ipv4Addr::new(203, 0, 113, 10));
        let key = domain_key("www.youtube.com");
        hello(&mut ledger, f, key.clone(), Duration::from_millis(10));
        ledger.observe(
            TcpObservation::AppBytes {
                flow: f,
                bytes: 1200,
            },
            Duration::from_millis(20),
        );
        ledger.observe(
            TcpObservation::AppBytes {
                flow: f,
                bytes: 800,
            },
            Duration::from_millis(30),
        );
        ledger.prune(Duration::from_millis(40));
        assert_eq!(
            ledger
                .endpoint(&key, Ipv4Addr::new(203, 0, 113, 10))
                .expect("endpoint")
                .bytes_after_hello,
            2000
        );
        assert_eq!(
            ledger
                .endpoint(&key, Ipv4Addr::new(203, 0, 113, 10))
                .expect("endpoint")
                .packets_after_hello,
            2
        );
    }

    #[test]
    fn a_stale_hint_does_not_supply_a_server_ttl() {
        let mut ledger =
            HealthLedger::with_limits(8, 8, Duration::from_secs(60), 8, Duration::from_secs(10));
        let f = flow(4003, Ipv4Addr::new(203, 0, 113, 11));
        let key = domain_key("t.co");
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(1),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_secs(11));
        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 11))
            .expect("endpoint");
        assert_eq!(endpoint.ttl.server_ttl, None);
        assert_eq!(endpoint.hello, 1);
    }

    #[test]
    fn endpoint_capacity_is_bounded() {
        let mut ledger =
            HealthLedger::with_limits(4, 8, Duration::from_secs(60), 8, Duration::from_secs(60));
        for index in 0..6u8 {
            let f = flow(u16::from(index), Ipv4Addr::new(203, 0, 113, index));
            hello(
                &mut ledger,
                f,
                domain_key(&format!("site{index}.example")),
                Duration::from_millis(u64::from(index)),
            );
        }
        assert_eq!(ledger.len(), 4);
    }

    #[test]
    fn one_rule_keeps_at_most_eight_addresses() {
        let mut ledger = HealthLedger::new();
        let key = domain_key("x.com");
        for index in 0..10u8 {
            let f = flow(u16::from(index), Ipv4Addr::new(203, 0, 113, index));
            hello(
                &mut ledger,
                f,
                key.clone(),
                Duration::from_millis(u64::from(index)),
            );
        }
        let addresses = ledger
            .endpoints
            .keys()
            .filter(|(rule, _)| rule == &key)
            .count();
        assert_eq!(addresses, DEFAULT_ENDPOINTS_PER_DOMAIN);
    }

    #[test]
    fn hops_estimate_uses_64_or_128() {
        assert_eq!(hops_from_ttl(64), Some(0));
        assert_eq!(hops_from_ttl(59), Some(5));
        assert_eq!(hops_from_ttl(120), Some(8));
        assert_eq!(hops_from_ttl(128), Some(0));
        assert_eq!(hops_from_ttl(200), None);
    }

    #[test]
    fn a_new_syn_drops_the_previous_connection_hint() {
        let mut ledger = HealthLedger::new();
        let f = flow(4100, Ipv4Addr::new(203, 0, 113, 20));
        let key = domain_key("x.com");
        let ip = Ipv4Addr::new(203, 0, 113, 20);
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(1),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_millis(2));
        // Новое соединение на том же пятикортеже не наследует старый TTL.
        ledger.observe(
            TcpObservation::Syn { flow: f, seq: 2 },
            Duration::from_millis(3),
        );
        assert!(!ledger.has_hello(f, Duration::from_millis(3)));
        ledger.observe(
            TcpObservation::Reset { flow: f, ttl: 64 },
            Duration::from_millis(4),
        );
        assert_eq!(
            ledger.endpoint(&key, ip).expect("endpoint").rst,
            0,
            "a reset of the new connection is not attributed"
        );
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 120 },
            Duration::from_millis(5),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_millis(6));

        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.hello, 2);
        assert_eq!(endpoint.ttl.server_ttl, Some(120));
        assert_eq!(endpoint.ttl.server_hops, Some(8));
    }

    #[test]
    fn buffered_bytes_stay_with_the_previous_connection() {
        let mut ledger = HealthLedger::new();
        let f = flow(4103, Ipv4Addr::new(203, 0, 113, 23));
        let ip = Ipv4Addr::new(203, 0, 113, 23);
        let first = domain_key("x.com");
        let second = domain_key("discord.com");
        hello(&mut ledger, f, first.clone(), Duration::from_millis(10));
        ledger.observe(
            TcpObservation::AppBytes {
                flow: f,
                bytes: 1200,
            },
            Duration::from_millis(20),
        );
        // Новый SYN до prune: байты должны уйти прежнему endpoint.
        ledger.observe(
            TcpObservation::Syn { flow: f, seq: 2 },
            Duration::from_millis(30),
        );
        hello(&mut ledger, f, second.clone(), Duration::from_millis(40));

        assert_eq!(
            ledger
                .endpoint(&first, ip)
                .expect("first endpoint")
                .bytes_after_hello,
            1200,
            "bytes before the new SYN belong to the first connection"
        );
        assert_eq!(
            ledger
                .endpoint(&second, ip)
                .expect("second endpoint")
                .bytes_after_hello,
            0,
            "the new connection must not inherit buffered bytes"
        );
    }

    #[test]
    fn a_second_hello_does_not_move_buffered_bytes() {
        let mut ledger = HealthLedger::new();
        let f = flow(4104, Ipv4Addr::new(203, 0, 113, 24));
        let ip = Ipv4Addr::new(203, 0, 113, 24);
        let first = domain_key("x.com");
        let second = domain_key("discord.com");
        hello(&mut ledger, f, first.clone(), Duration::from_millis(10));
        ledger.observe(
            TcpObservation::AppBytes {
                flow: f,
                bytes: 900,
            },
            Duration::from_millis(20),
        );
        // Повторный Hello по тому же потоку с другим правилом без SYN.
        hello(&mut ledger, f, second.clone(), Duration::from_millis(30));

        assert_eq!(
            ledger
                .endpoint(&first, ip)
                .expect("first endpoint")
                .bytes_after_hello,
            900
        );
        assert_eq!(
            ledger
                .endpoint(&second, ip)
                .expect("second endpoint")
                .bytes_after_hello,
            0
        );
    }

    #[test]
    fn pre_hello_connect_resets_are_kept_per_address() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 30);
        let first = flow(4200, ip);
        let second = flow(4201, ip);
        let key = domain_key("x.com");
        ledger.observe(
            TcpObservation::Syn {
                flow: first,
                seq: 1,
            },
            Duration::ZERO,
        );
        ledger.observe(
            TcpObservation::ConnectReset {
                flow: first,
                ttl: 64,
            },
            Duration::from_millis(1),
        );
        hello(&mut ledger, second, key.clone(), Duration::from_millis(2));
        let phase = ledger
            .tcp_phase(ip, Duration::from_millis(2))
            .expect("phase");
        assert_eq!(phase.connect_reset, 1);
    }

    #[test]
    fn mismatch_is_recomputed_when_the_server_ttl_arrives_later() {
        let mut ledger = HealthLedger::new();
        let f = flow(4_300, Ipv4Addr::new(203, 0, 113, 31));
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::ZERO);
        ledger.observe(
            TcpObservation::Reset { flow: f, ttl: 64 },
            Duration::from_millis(1),
        );
        ledger.observe(
            TcpObservation::ServerHello { flow: f, ttl: 59 },
            Duration::from_millis(2),
        );
        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 31))
            .expect("endpoint");
        assert_eq!(endpoint.ttl.server_ttl, Some(59));
        assert!(endpoint.ttl.rst_ttl_mismatch);
    }

    #[test]
    fn tcp_phase_is_bounded_and_expires() {
        let mut ledger =
            HealthLedger::with_limits(2, 8, Duration::from_secs(60), 8, Duration::from_secs(60));
        for index in 0..5u8 {
            let f = flow(4_400 + u16::from(index), Ipv4Addr::new(198, 51, 100, index));
            ledger.observe(
                TcpObservation::Syn { flow: f, seq: 1 },
                Duration::from_millis(u64::from(index)),
            );
        }
        assert_eq!(
            ledger.tcp.len(),
            2,
            "the phase map is bounded by endpoint capacity"
        );

        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 40);
        let f = flow(4_410, ip);
        let key = domain_key("x.com");
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(1),
        );
        ledger.prune(Duration::from_secs(700));
        hello(
            &mut ledger,
            flow(4_411, ip),
            key.clone(),
            Duration::from_secs(701),
        );
        assert!(ledger.tcp_phase(ip, Duration::from_secs(701)).is_none());
    }

    #[test]
    fn a_timeout_reaches_the_endpoint_after_the_hint_expires() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 50);
        let f = flow(4_500, ip);
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::ZERO);
        // Дефолтный hint TTL — 120 с: к моменту timeout подсказки уже нет, но
        // закреплённый за потоком ключ обязан сохранить исход.
        ledger.observe(
            TcpObservation::Timeout {
                flow: f,
                key: key.clone(),
            },
            Duration::from_secs(120),
        );
        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.timeout, 1);
    }

    #[test]
    fn the_tcp_phase_counters_reset_each_window() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 51);
        let f = flow(4_510, ip);
        for at in [Duration::ZERO, Duration::from_secs(30)] {
            ledger.observe(TcpObservation::SynAck { flow: f, ttl: 59 }, at);
        }
        let phase = ledger
            .tcp_phase(ip, Duration::from_secs(30))
            .expect("phase");
        assert_eq!(phase.syn_ack, 2, "both replies are inside one window");
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_secs(61),
        );
        let phase = ledger
            .tcp_phase(ip, Duration::from_secs(61))
            .expect("phase");
        assert_eq!(phase.syn_ack, 1, "a new window starts after a minute");
    }
    #[test]
    fn an_expired_phase_window_is_not_returned() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 60);
        let f = flow(4_600, ip);
        ledger.observe(TcpObservation::SynAck { flow: f, ttl: 59 }, Duration::ZERO);
        assert!(ledger.tcp_phase(ip, Duration::from_secs(30)).is_some());
        assert!(
            ledger.tcp_phase(ip, Duration::from_secs(61)).is_none(),
            "counters outside the window must not be reported"
        );
    }

    #[test]
    fn a_reset_after_the_hint_expiry_uses_the_recorded_classification() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 61);
        let f = flow(4_610, ip);
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::ZERO);
        // Hint TTL 120 s, classification TTL 600 s: the reset is still injected.
        assert!(ledger.has_hello(f, Duration::from_secs(130)));
        ledger.observe(
            TcpObservation::Reset { flow: f, ttl: 64 },
            Duration::from_secs(130),
        );
        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.rst, 1);
        assert_eq!(endpoint.ttl.injector_ttl, Some(64));
    }

    #[test]
    fn alert_and_retransmit_reach_the_endpoint() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 70);
        let f = flow(4_700, ip);
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::ZERO);
        ledger.observe(
            TcpObservation::Alert { flow: f, ttl: 64 },
            Duration::from_millis(1),
        );
        ledger.observe(
            TcpObservation::Retransmit {
                flow: f,
                key: key.clone(),
            },
            Duration::from_millis(2),
        );
        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.alert, 1);
        assert_eq!(endpoint.retransmit, 1);
    }

    #[test]
    fn a_syn_retransmission_keeps_the_classification() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 80);
        let f = flow(4_800, ip);
        let key = domain_key("x.com");
        ledger.observe(TcpObservation::Syn { flow: f, seq: 7 }, Duration::ZERO);
        ledger.observe(
            TcpObservation::SynAck { flow: f, ttl: 59 },
            Duration::from_millis(1),
        );
        hello(&mut ledger, f, key.clone(), Duration::from_millis(2));
        // Тот же seq — ретрансмиссия SYN, привязка и классификация сохраняются.
        ledger.observe(
            TcpObservation::Syn { flow: f, seq: 7 },
            Duration::from_millis(3),
        );
        assert!(ledger.has_hello(f, Duration::from_millis(3)));
        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.hello, 1);
    }

    #[test]
    fn a_late_alert_uses_the_recorded_classification() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 81);
        let f = flow(4_810, ip);
        let key = domain_key("x.com");
        hello(&mut ledger, f, key.clone(), Duration::ZERO);
        ledger.observe(
            TcpObservation::Alert { flow: f, ttl: 64 },
            Duration::from_secs(130),
        );
        let endpoint = ledger.endpoint(&key, ip).expect("endpoint");
        assert_eq!(endpoint.alert, 1);
    }
    #[test]
    fn has_hello_follows_the_classified_ttl() {
        let mut ledger =
            HealthLedger::with_limits(8, 8, Duration::from_secs(60), 8, Duration::from_secs(10));
        let f = flow(4101, Ipv4Addr::new(203, 0, 113, 21));
        assert!(!ledger.has_hello(f, Duration::ZERO));
        hello(
            &mut ledger,
            f,
            domain_key("x.com"),
            Duration::from_millis(1),
        );
        assert!(ledger.has_hello(f, Duration::from_millis(5)));
        assert!(
            ledger.has_hello(f, Duration::from_secs(20)),
            "the classification outlives the short hint"
        );
        assert!(!ledger.has_hello(f, Duration::from_secs(700)));
    }

    #[test]
    fn a_hello_extends_the_hint_for_later_observations() {
        let mut ledger =
            HealthLedger::with_limits(8, 8, Duration::from_secs(60), 8, Duration::from_secs(10));
        let f = flow(4102, Ipv4Addr::new(203, 0, 113, 22));
        let key = domain_key("x.com");
        // Hello на 9-й секунде: без продления подсказка умерла бы на 10-й.
        ledger.observe(TcpObservation::Syn { flow: f, seq: 1 }, Duration::ZERO);
        hello(&mut ledger, f, key.clone(), Duration::from_secs(9));
        ledger.observe(
            TcpObservation::ServerHello { flow: f, ttl: 59 },
            Duration::from_secs(12),
        );
        let endpoint = ledger
            .endpoint(&key, Ipv4Addr::new(203, 0, 113, 22))
            .expect("endpoint");
        assert_eq!(endpoint.server_hello, 1);
        assert_eq!(endpoint.ttl.server_ttl, Some(59));
    }

    #[test]
    fn domain_counts_stay_in_sync_across_eviction_and_prune() {
        let mut ledger =
            HealthLedger::with_limits(3, 2, Duration::from_secs(60), 8, Duration::from_secs(60));
        let a = domain_key("a.example");
        let b = domain_key("b.example");
        let ip1 = Ipv4Addr::new(203, 0, 113, 1);
        let ip2 = Ipv4Addr::new(203, 0, 113, 2);
        let ip3 = Ipv4Addr::new(203, 0, 113, 3);
        let ip4 = Ipv4Addr::new(203, 0, 113, 4);

        // Per-domain eviction keeps 2 endpoints for `a`.
        hello(
            &mut ledger,
            flow(5_001, ip1),
            a.clone(),
            Duration::from_secs(1),
        );
        hello(
            &mut ledger,
            flow(5_002, ip2),
            a.clone(),
            Duration::from_secs(2),
        );
        hello(
            &mut ledger,
            flow(5_003, ip3),
            a.clone(),
            Duration::from_secs(3),
        );
        assert_eq!(ledger.domain_counts.get(&a).copied(), Some(2));
        assert_eq!(ledger.len(), 2);
        assert!(ledger.endpoint(&a, ip1).is_none());

        // Adding `b` fills global endpoint_capacity=3 without evicting `a`.
        hello(
            &mut ledger,
            flow(5_004, ip4),
            b.clone(),
            Duration::from_secs(4),
        );
        assert_eq!(ledger.domain_counts.get(&a).copied(), Some(2));
        assert_eq!(ledger.domain_counts.get(&b).copied(), Some(1));
        assert_eq!(ledger.len(), 3);

        // Re-introducing ip1 under `b` evicts the oldest global endpoint (ip2 of `a`).
        hello(
            &mut ledger,
            flow(5_005, ip1),
            b.clone(),
            Duration::from_secs(5),
        );
        assert_eq!(ledger.domain_counts.get(&a).copied(), Some(1));
        assert_eq!(ledger.domain_counts.get(&b).copied(), Some(2));
        assert!(ledger.endpoint(&a, ip2).is_none());

        // Pruning expires all entries and clears domain_counts.
        ledger.prune(Duration::from_secs(100));
        assert!(ledger.is_empty());
        assert!(ledger.domain_counts.is_empty());

        // Hint eviction flushes buffered bytes and keeps domain_counts in sync.
        let mut hint_ledger =
            HealthLedger::with_limits(4, 2, Duration::from_secs(60), 2, Duration::from_secs(60));
        hello(
            &mut hint_ledger,
            flow(5_001, ip1),
            a.clone(),
            Duration::from_secs(1),
        );
        hint_ledger.observe(
            TcpObservation::AppBytes {
                flow: flow(5_001, ip1),
                bytes: 500,
            },
            Duration::from_secs(1),
        );
        hello(
            &mut hint_ledger,
            flow(5_002, ip2),
            a.clone(),
            Duration::from_secs(2),
        );
        hello(
            &mut hint_ledger,
            flow(5_003, ip3),
            b.clone(),
            Duration::from_secs(3),
        );
        assert_eq!(
            hint_ledger
                .endpoint(&a, ip1)
                .expect("endpoint")
                .bytes_after_hello,
            500
        );
        assert_eq!(hint_ledger.domain_counts.get(&a).copied(), Some(2));
        assert_eq!(hint_ledger.domain_counts.get(&b).copied(), Some(1));
    }

    #[test]
    fn server_hops_for_reads_synack_hint_before_hello_and_falls_back_to_endpoint() {
        let mut ledger = HealthLedger::new();
        let ip = Ipv4Addr::new(203, 0, 113, 91);
        let first_flow = flow(6_001, ip);
        let second_flow = flow(6_002, ip);
        let third_flow = flow(6_003, ip);
        let key = domain_key("cold.example");

        assert_eq!(ledger.server_hops_for(&first_flow, &key, ip), None);
        assert_eq!(ledger.injector_hops_for(&first_flow, &key, ip), None);

        // Cold flow: SYN-ACK arrives before TcpObservation::Hello.
        ledger.observe(
            TcpObservation::Syn {
                flow: first_flow,
                seq: 10,
            },
            Duration::ZERO,
        );
        ledger.observe(
            TcpObservation::SynAck {
                flow: first_flow,
                ttl: 54,
            },
            Duration::from_millis(5),
        );
        assert_eq!(ledger.server_hops_for(&first_flow, &key, ip), Some(10));
        assert!(ledger.endpoint(&key, ip).is_none());

        // Hello promotes the hint to endpoint health.
        hello(
            &mut ledger,
            first_flow,
            key.clone(),
            Duration::from_millis(10),
        );
        ledger.observe(
            TcpObservation::Reset {
                flow: first_flow,
                ttl: 60,
            },
            Duration::from_millis(20),
        );
        assert_eq!(ledger.injector_hops_for(&first_flow, &key, ip), Some(4));

        // Second flow has no SYN-ACK hint yet, so it falls back to endpoint server_hops.
        assert_eq!(ledger.server_hops_for(&second_flow, &key, ip), Some(10));
        assert_eq!(ledger.injector_hops_for(&second_flow, &key, ip), Some(4));

        // Third flow observes its own SYN-ACK with a different hop count; hint wins.
        ledger.observe(
            TcpObservation::SynAck {
                flow: third_flow,
                ttl: 58,
            },
            Duration::from_millis(30),
        );
        assert_eq!(ledger.server_hops_for(&third_flow, &key, ip), Some(6));
    }
}
