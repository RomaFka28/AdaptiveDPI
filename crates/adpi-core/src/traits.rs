//! Порты чистого ядра, которые реализуют адаптеры, fake'и и тесты.
//!
//! Все traits object-safe и используют только типы adpi-model и std. WinDivert,
//! Tokio и Windows handles не упоминаются, поэтому ядро проверяется
//! детерминированными fake'ами.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_model::{
    AuditEvent, ConfigVersion, Decision, DomainName, FlowKey, PacketAddr, PacketRecord,
};

use crate::metric_names::CounterId;
use crate::rules::RuleKey;

/// Источник захваченных пакетов.
///
/// Ok(None) означает штатное завершение источника; ошибка означает сбой
/// захвата, и вызывающий код обязан сохранить fail-open.
pub trait PacketSource {
    /// Ошибка конкретного адаптера захвата.
    type Error;

    /// Ждёт один пакет или завершения источника.
    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error>;
}

/// Приёмник для reinject и синтетических пакетов.
pub trait PacketSink {
    /// Ошибка конкретного адаптера отправки.
    type Error;

    /// Отправляет один пакет.
    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error>;

    /// Отправляет один пакет по заимствованным байтам и адресу.
    ///
    /// Default implementation builds a [`PacketRecord`] and calls [`Self::send`],
    /// so every existing sink keeps its behaviour. An adapter may override it to
    /// avoid the copy only for synthetic packets it injects immediately: the
    /// override is not required to release a pending capture, so a real captured
    /// or rewritten packet must go through [`Self::send`].
    fn send_parts(&mut self, bytes: &[u8], addr: &PacketAddr) -> Result<(), Self::Error> {
        self.send(&PacketRecord::new(bytes, *addr))
    }

    /// Освобождает захваченный пакет из in-flight очереди при намеренном сбросе
    /// (например, при быстром отбое QUIC для allowlist-доменов).
    fn discard(&mut self, _packet: &PacketRecord) {}
}

/// Источник времени с раздельными monotonic и wall-clock представлениями.
///
/// Monotonic time отсчитывается от произвольного начала и единственный подходит
/// для timeout, latency и quarantine. Wall-clock возвращает миллисекунды Unix
/// epoch для аудита; он может прыгать при коррекции системных часов и не должен
/// управлять интервалами. Тесты подают вручную продвигаемые часы без sleep.
pub trait Clock {
    /// Возвращает текущее monotonic time.
    fn now(&self) -> Duration;

    /// Возвращает миллисекунды Unix epoch для аудита.
    fn wall_clock_ms(&self) -> u64;
}

/// Приёмник счётчиков и наблюдений задержки.
pub trait Metrics {
    /// Добавляет delta к именованному счётчику.
    fn increment(&self, metric: &str, delta: u64);

    /// Добавляет delta к счётчику горячего пути по его идентификатору.
    ///
    /// Реализация по умолчанию переходит на [`Metrics::increment`] с
    /// каноническим именем, поэтому fake'и и простые sink'и менять не нужно.
    /// Синк, который хранит горячие счётчики без имени, переопределяет метод и
    /// не платит за поиск по строке.
    fn increment_id(&self, id: CounterId, delta: u64) {
        self.increment(id.name(), delta);
    }

    /// Записывает одно наблюдение длительности для именованной метрики.
    fn observe(&self, metric: &str, value: Duration);
}

/// Debug-форма порта `Metrics` для структур, которые держат его в поле.
///
/// Rust не разрешает `dyn Metrics + Debug`: второй не-auto trait в trait object
/// запрещён (E0225). Этот supertrait сохраняет ровно то, что нужно селектору:
/// `Selector` остаётся `Debug`, а порт остаётся без `Send`/`Sync`, поэтому
/// существующий Rc-based `FakeMetrics` продолжает работать.
pub trait MetricsDebug: Metrics + std::fmt::Debug {}

impl<T: Metrics + std::fmt::Debug + ?Sized> MetricsDebug for T {}

/// Отображает удалённый IP в ранее наблюдённый домен.
pub trait DomainResolver {
    /// Возвращает канонический домен для IP, если он известен.
    fn by_ip(&self, ip: IpAddr) -> Option<DomainName>;

    /// Returns a domain using the observation time and cache TTL.
    ///
    /// Expiring adapters override this method. The default preserves compatibility
    /// with resolvers whose entries do not become stale.
    fn by_ip_at(&self, ip: IpAddr, _now_ms: u64) -> Option<DomainName> {
        self.by_ip(ip)
    }
}

/// Read-side доступ к активной конфигурации.
///
/// Первой фазе нужна только версия для логов и аудита; валидированный apply
/// добавляет конфигурационный крейт после появления схемы.
pub trait ConfigStore {
    /// Возвращает версию активной конфигурации.
    fn current_version(&self) -> ConfigVersion;
}

/// Наблюдённый исход TLS handshake.
///
/// Значение — сигнал качества для controller'а, а не замена EWMA-оценке,
/// Wilson lower bound, dwell/hysteresis, quarantine и глобальному breaker'у.
/// Pipeline публикует исход ровно один раз на handshake и снимает pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandshakeOutcome {
    /// Входящий ServerHello коррелирован с исходящим ClientHello.
    Success,
    /// Входящий RST коррелирован с ожидающим ответа ClientHello.
    Reset,
    /// Pin истёк по TTL, не увидев ServerHello или RST.
    Timeout,
    /// ClientHello повторно отправлен после исчерпания ограниченного бюджета
    /// ретрансмиссий и без ответа.
    Retransmit,
}

impl HandshakeOutcome {
    /// Возвращает true только для [`HandshakeOutcome::Success`].
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }

    /// Возвращает true для исходов, которые controller учитывает как отказ.
    #[must_use]
    pub const fn is_failure(self) -> bool {
        !self.is_success()
    }
}

/// Identifies one concrete domain-probe reservation.
///
/// The generation makes an outcome idempotent: expiry already records one
/// breaker failure, and a late outcome carrying an older token must not record
/// a second one or remove a newer probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeToken {
    /// Monotonic probe generation within the domain state.
    pub generation: u64,
    /// Absolute probe deadline.
    pub deadline: Duration,
}

/// Probe ownership captured while a handshake pin is still alive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowProbeOwnership {
    /// The concrete domain-probe token, when the flow owned one.
    pub domain_probe: Option<ProbeToken>,
    /// The flow was executing the global half-open probe.
    pub global_probe: bool,
}

/// Решение для потока, у которого известен только IPv4 назначения.
///
/// Ключ состояния всегда [`RuleKey::Ipv4`]: он создаётся конструктором из
/// адреса и не может быть подменён доменным ключом кастомным контроллером.
/// Pipeline дополнительно сверяет ключ с адресом назначения и при
/// несовпадении уходит в fail-open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpFlowDecision {
    key: RuleKey,
    /// Решение селектора по CIDR-правилам.
    pub decision: Decision,
}

impl IpFlowDecision {
    /// Создаёт решение для адреса `ip`; ключ всегда `RuleKey::Ipv4(ip)`.
    #[must_use]
    pub fn new(ip: Ipv4Addr, decision: Decision) -> Self {
        Self {
            key: RuleKey::Ipv4(ip),
            decision,
        }
    }

    /// Возвращает ключ состояния селектора (всегда [`RuleKey::Ipv4`]).
    #[must_use]
    pub fn key(&self) -> &RuleKey {
        &self.key
    }

    /// Возвращает адрес, для которого построено решение.
    #[must_use]
    pub fn ipv4(&self) -> Ipv4Addr {
        self.key
            .as_ipv4()
            .expect("IpFlowDecision key is always IPv4")
    }
}

/// Политика превращает поток и его домен в решение.
pub trait Controller {
    /// Совместимый вход без явного времени.
    ///
    /// Не авторитетен для адаптивных политик: production pipeline вызывает
    /// decide_at. Default implementation сохраняет поведение старых controller'ов.
    fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision;

    /// Принимает решение с явным monotonic timestamp.
    ///
    /// Адаптивные политики переопределяют метод; старые controller'ы сохраняют
    /// прежнее поведение через default implementation.
    fn decide_at(
        &mut self,
        flow: &FlowKey,
        domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        let _ = now;
        self.decide(flow, domain)
    }

    /// Принимает решение для потока без домена по IPv4 назначения.
    ///
    /// Pipeline вызывает метод только для первого сегмента данных, когда нет
    /// ни SNI, ни Host, ни свежей записи resolver. Default implementation
    /// возвращает None: старая политика не знает IP-правил, и поток остаётся
    /// direct. None — штатный fail-open, а не ошибка.
    fn decide_ip(
        &mut self,
        _flow: &FlowKey,
        _ip: Ipv4Addr,
        _now: Duration,
    ) -> Option<IpFlowDecision> {
        None
    }

    /// Возвращает активную стратегию для домена или IPv4 без изменения состояния.
    ///
    /// Используется opt-in путём `syndata` на чистом `SYN`, чтобы не создавать
    /// пины, не обновлять `last_now` и не публиковать status-события.
    fn peek_strategy(
        &self,
        _domain: Option<&DomainName>,
        _ip: Ipv4Addr,
        _now: Duration,
    ) -> Option<adpi_model::StrategyId> {
        None
    }

    /// Принимает audit event, возникший при обработке потока.
    fn observe(&self, event: &AuditEvent);

    /// Records the classification evidence observed for a domain.
    ///
    /// Default is a no-op so existing custom controllers stay unchanged.
    fn note_domain_evidence(
        &mut self,
        _domain: &DomainName,
        _evidence: crate::classify::ClassificationEvidence,
    ) {
    }

    /// Публикует traffic-сводку для control plane.
    ///
    /// Presentation-only односторонний хук: pipeline вызывает его на
    /// maintenance-проходе после prune. Контроллер, принимающий решения, не
    /// должен читать сводку обратно; default ничего не делает.
    fn publish_traffic(&self, _traffic: &crate::traffic::TrafficLedger) {}

    /// Завершает pin потока после handshake.
    fn complete_flow(&mut self, _flow: &FlowKey) {}

    /// Начинает новое поколение сетевых наблюдений после стабилизации интерфейса.
    fn network_changed(&mut self) {}

    /// Возвращает true, если поток сейчас обслуживается под тестовым override.
    ///
    /// Используется pipeline для изоляции калибровочных соединений от
    /// `ConnectionVerdicts`, пассивных health-наблюдений и адаптивного обучения.
    fn is_override_flow(&self, _flow: &FlowKey) -> bool {
        false
    }

    /// Запоминает IP-вердикты (TcpFailing, Intercepted) для гейта смены.
    ///
    /// Pipeline вызывает метод перед решением для IPv4-адреса. Default
    /// implementation ничего не делает: старые controller'ы не знают IP-фаз.
    fn note_ip_state(
        &mut self,
        _ip: std::net::Ipv4Addr,
        _tcp_failing: bool,
        _intercepted: bool,
        _now: Duration,
    ) {
    }

    /// Возвращает true, если сейчас действует пассивный режим и его
    /// сокращённый таймаут наблюдения handshake.
    ///
    /// Default true сохраняет поведение старых controller'ов и тестов,
    /// которые задают таймаут напрямую; SelectorController выключает его при
    /// включённом администратором auto_switch.
    fn passive_timeout_active(&self) -> bool {
        true
    }

    /// Учитывает успешный handshake.
    fn record_success(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &adpi_model::StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
    }

    /// Учитывает неуспешный handshake.
    fn record_failure(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &adpi_model::StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
    }

    /// Учитывает наблюдённый исход handshake вместе с его доказательством.
    ///
    /// Pipeline вызывает метод ровно один раз на handshake. Реализация по
    /// умолчанию намеренно ничего не делает: до Task 12 автоматическое
    /// переключение стратегий выключено, и наблюдение не должно незаметно
    /// включать адаптацию. Task 12 переопределяет метод, проверяет
    /// `auto_switch` и только затем передаёт исход в record_success или
    /// record_failure.
    fn record_outcome(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &adpi_model::StrategyId,
        _outcome: HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
    ) {
    }

    /// Returns probe ownership for a pinned flow.
    ///
    /// The pipeline captures this when it creates the pending handshake. A pin
    /// can expire before a Timeout outcome is published, and losing that
    /// ownership would make a planned domain probe look like global
    /// degradation.
    fn flow_probe_ownership(&self, _flow: &FlowKey) -> FlowProbeOwnership {
        FlowProbeOwnership::default()
    }

    /// Records a handshake outcome with the probe ownership captured earlier.
    ///
    /// Default implementation preserves compatibility with controllers that do
    /// not distinguish domain and global probes.
    #[allow(clippy::too_many_arguments)]
    fn record_outcome_with_probe(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &adpi_model::StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        _ownership: FlowProbeOwnership,
    ) {
        self.record_outcome(flow, domain, strategy, outcome, latency, now);
    }

    /// Records a handshake outcome for the exact selector key.
    ///
    /// The pipeline captures the key together with the pin, so an outcome for
    /// an IPv4 rule can never be applied to a same-named domain. The default
    /// delegates domain keys to [Controller::record_outcome_with_probe] and
    /// ignores IPv4 keys, preserving custom controllers that predate IP rules.
    #[allow(clippy::too_many_arguments)]
    fn record_outcome_for_key_with_probe(
        &mut self,
        flow: &FlowKey,
        key: &RuleKey,
        strategy: &adpi_model::StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        if let RuleKey::Domain(domain) = key {
            self.record_outcome_with_probe(
                flow, domain, strategy, outcome, latency, now, ownership,
            );
        }
    }

    /// Уведомляет о защёлкнутом негативном вердикте стратегии.
    ///
    /// P2 использует это только для shadow-измерения: реализация может
    /// запомнить бан для would-switch, но не меняет решение по пакетам.
    /// Default — no-op, чтобы существующие controller'ы компилировались без
    /// изменений.
    fn note_verdict_ban(
        &mut self,
        _rule: &RuleKey,
        _ip: Ipv4Addr,
        _strategy: &adpi_model::StrategyId,
        _kind: crate::verdicts::Verdict,
        _until: Duration,
    ) {
    }

    /// Возвращает `true`, если автоматическое переключение стратегий включено.
    fn auto_switch(&self) -> bool {
        false
    }

    /// Обрабатывает `own_collapse` goodput для правила.
    fn handle_goodput_collapse(
        &mut self,
        _rule: &RuleKey,
        _current_bps: u64,
        _now: Duration,
    ) -> Option<adpi_model::StrategyId> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingSink {
        sent: Vec<PacketRecord>,
    }

    impl PacketSink for RecordingSink {
        type Error = std::convert::Infallible;

        fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
            self.sent.push(packet.clone());
            Ok(())
        }
    }

    #[test]
    fn default_send_parts_builds_the_packet_a_caller_would_send() {
        let bytes = b"borrowed datagram bytes";
        let addr = PacketAddr::outbound()
            .with_impostor(true)
            .with_preserve_tcp_checksum(true)
            .with_timestamp(42);
        let expected = PacketRecord::new(bytes, addr);

        let mut sent_directly = RecordingSink::default();
        sent_directly.send(&expected).expect("send");

        let mut sent_in_parts = RecordingSink::default();
        sent_in_parts
            .send_parts(expected.bytes(), &expected.addr)
            .expect("send_parts");

        assert_eq!(sent_in_parts.sent, sent_directly.sent);
        assert_eq!(sent_in_parts.sent[0].bytes(), bytes);
        assert_eq!(sent_in_parts.sent[0].addr, addr);
    }
}
