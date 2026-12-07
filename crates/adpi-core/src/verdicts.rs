//! Чистая модель вердиктов и свидетельств P2.
//!
//! Модуль не принимает решений и не ходит в сеть: он хранит и ограничивает
//! свидетельства, а правила вердиктов выражены методами. Проводка событий
//! pipeline и селектор — следующий шаг; здесь только данные, пороги и тесты.
//! Семантика — `docs/p2-semantics.md`.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_model::{DomainName, FlowKey, StrategyId};

/// Порог серверных байт, выше которого соединение считается здоровым.
pub const HEALTHY_BYTES: u64 = 32 * 1024;

/// Скользящее окно свидетельств.
pub const DEFAULT_VERDICT_WINDOW: Duration = Duration::from_secs(600);

/// TTL выданного негативного вердикта и бана стратегии.
pub const DEFAULT_VERDICT_TTL: Duration = Duration::from_secs(3_600);

/// TTL попытки TCP и записи SNI.
pub const DEFAULT_ATTEMPT_TTL: Duration = Duration::from_secs(600);

/// Максимум попыток TCP на один адрес.
pub const DEFAULT_ATTEMPTS_PER_IP: usize = 128;

/// Глобальный максимум попыток TCP.
pub const DEFAULT_ATTEMPTS_CAPACITY: usize = 8_192;

/// Максимум хостов SNI на один адрес.
pub const DEFAULT_SNI_PER_IP: usize = 8;

/// Минимум SYN-попыток для вердикта `TcpFailing`.
pub const TCP_FAILING_MIN_ATTEMPTS: u32 = 4;

/// Минимум разных портов для негативного вердикта.
pub const MIN_FAILED_PORTS: usize = 2;

/// Вердикт, выданный по свидетельствам.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Соединение подтвердило рабочий обход.
    Healthy,
    /// TLS-отказы на нескольких потоках без ServerHello.
    TlsFailing,
    /// RST с уверенным injector-TTL.
    InjectedReset,
    /// Stall после payload при малых байтах.
    Throttled,
}

impl Verdict {
    /// Возвращает true для вердиктов, которые банят стратегию.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        !matches!(self, Self::Healthy)
    }
}

/// Происхождение RST после ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RstOrigin {
    /// TTL не совпал с серверным.
    Injector,
    /// TTL совпал с серверным (или fake долетел до сервера).
    Server,
    /// Серверный TTL неизвестен.
    Unknown,
}

/// Свидетельства одного соединения (потока).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnEvidence {
    /// Стратегия, закреплённая на Hello.
    pub strategy: StrategyId,
    /// Клиентский порт.
    pub src_port: u16,
    /// Наблюдался SYN-ACK.
    pub synack_seen: bool,
    /// Наблюдался ServerHello.
    pub server_hello: bool,
    /// Серверные байты после hello.
    pub bytes: u64,
    /// Серверные пакеты после hello.
    pub packets: u64,
    /// Клиент отправил payload.
    pub client_payload: bool,
    /// Наблюдался TLS alert.
    pub alert: bool,
    /// Происхождение RST после hello.
    pub rst_origin: Option<RstOrigin>,
    /// Выданный вердикт соединения.
    pub verdict: Option<Verdict>,
    /// Время последнего наблюдения.
    pub last_seen: Duration,
}

impl ConnEvidence {
    /// Создаёт свидетельство нового соединения.
    #[must_use]
    pub fn new(strategy: StrategyId, src_port: u16, now: Duration) -> Self {
        Self {
            strategy,
            src_port,
            synack_seen: false,
            server_hello: false,
            bytes: 0,
            packets: 0,
            client_payload: false,
            alert: false,
            rst_origin: None,
            verdict: None,
            last_seen: now,
        }
    }

    /// Учитывает серверные байты; возвращает Healthy при пересечении порога.
    pub fn add_bytes(&mut self, bytes: usize, now: Duration) -> Option<Verdict> {
        self.last_seen = now;
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        if self.bytes >= HEALTHY_BYTES && self.server_hello && self.synack_seen && !self.alert {
            return self.latch(Verdict::Healthy, now);
        }
        None
    }

    /// Фиксирует clean close по FIN.
    ///
    /// Preconnect (ноль байтов) и закрытие без клиентского payload Healthy не
    /// дают.
    pub fn close_by_fin(&mut self, now: Duration) -> Option<Verdict> {
        self.last_seen = now;
        if self.server_hello
            && self.synack_seen
            && self.client_payload
            && self.bytes > 0
            && !self.alert
            && self.rst_origin != Some(RstOrigin::Injector)
        {
            return self.latch(Verdict::Healthy, now);
        }
        None
    }

    /// Защёлкивает вердикт соединения; повторный Healthy не выдаётся.
    fn latch(&mut self, verdict: Verdict, now: Duration) -> Option<Verdict> {
        if self.verdict.is_some() {
            return None;
        }
        self.verdict = Some(verdict);
        self.last_seen = now;
        Some(verdict)
    }
}

/// Свидетельства стратегии на одном `(хост, IP)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrategyEvidence {
    /// Последний Healthy в окне.
    pub last_healthy_at: Option<Duration>,
    /// Последний провал на порт.
    fail_ports: BTreeMap<u16, Duration>,
    /// Вид последнего провала.
    pub last_fail_kind: Option<Verdict>,
    /// Выданный вердикт стратегии.
    pub verdict: Option<(Verdict, Duration)>,
    /// До какого момента стратегия забанена.
    pub banned_until: Option<Duration>,
    /// Причина бана.
    pub ban_reason: Option<Verdict>,
}

impl StrategyEvidence {
    /// Учитывает Healthy стратегии.
    ///
    /// Свежий Healthy обновляет окно guard'а, но не снимает уже защёлкнутый
    /// негатив: ban держится до TTL, иначе успех старых потоков после смены
    /// стирал бы ban и получался flapping.
    pub fn record_healthy(&mut self, now: Duration) {
        self.last_healthy_at = Some(now);
        let latched_negative = self
            .verdict
            .is_some_and(|(verdict, _)| verdict.is_negative())
            && self.is_banned(now);
        if !latched_negative {
            self.verdict = Some((Verdict::Healthy, now));
            self.banned_until = None;
            self.ban_reason = None;
        }
    }

    /// Учитывает негативное свидетельство на порту.
    ///
    /// Вердикт выдаётся, когда в окне набралось [`MIN_FAILED_PORTS`] разных
    /// портов и не было Healthy; после выдачи он защёлкивается до TTL.
    pub fn record_failure(&mut self, port: u16, kind: Verdict, now: Duration) -> Option<Verdict> {
        if self.is_banned(now) {
            return None;
        }
        self.prune_window(now);
        self.fail_ports.insert(port, now);
        self.last_fail_kind = Some(kind);
        let healthy_recent = self
            .last_healthy_at
            .is_some_and(|at| now.saturating_sub(at) < DEFAULT_VERDICT_WINDOW);
        // Guard смешанных свидетельств не применяется к Throttled: мелкие
        // успехи не опровергают троттлинг больших потоков.
        let guarded =
            healthy_recent && matches!(kind, Verdict::TlsFailing | Verdict::InjectedReset);
        if self.fail_ports.len() < MIN_FAILED_PORTS || guarded {
            return None;
        }
        self.verdict = Some((kind, now));
        if kind.is_negative() {
            self.banned_until = Some(now.saturating_add(DEFAULT_VERDICT_TTL));
            self.ban_reason = Some(kind);
        }
        Some(kind)
    }

    /// Возвращает число портов с провалом в окне.
    #[must_use]
    pub fn failed_ports(&self, now: Duration) -> usize {
        self.fail_ports
            .values()
            .filter(|at| now.saturating_sub(**at) < DEFAULT_VERDICT_WINDOW)
            .count()
    }

    /// Возвращает true, если стратегия забанена.
    #[must_use]
    pub fn is_banned(&self, now: Duration) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    fn prune_window(&mut self, now: Duration) {
        self.fail_ports
            .retain(|_, at| now.saturating_sub(*at) < DEFAULT_VERDICT_WINDOW);
        while self.fail_ports.len() > 4 {
            let oldest = self
                .fail_ports
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(port, _)| *port);
            if let Some(port) = oldest {
                self.fail_ports.remove(&port);
            } else {
                break;
            }
        }
    }
}

/// Одна SYN-попытка адреса.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpAttempt {
    /// Sequence первого SYN.
    pub syn_seq: Option<u32>,
    /// Число SYN с тем же seq.
    pub syn_count: u8,
    /// Время первого SYN.
    pub first_syn: Duration,
    /// Время последнего SYN.
    pub last_syn: Duration,
    /// Время SYN-ACK.
    pub synack_at: Option<Duration>,
    /// Время connect-RST.
    pub connect_rst_at: Option<Duration>,
}

impl TcpAttempt {
    /// Учитывает SYN; повтор с тем же seq увеличивает счётчик.
    pub fn observe_syn(&mut self, seq: u32, now: Duration) {
        if self.syn_seq == Some(seq) {
            self.syn_count = self.syn_count.saturating_add(1);
        } else {
            self.syn_seq = Some(seq);
            self.syn_count = 1;
            self.first_syn = now;
        }
        self.last_syn = now;
    }

    /// Возвращает true для исчерпания SYN-ретрансмиссий.
    #[must_use]
    pub fn is_blackhole(&self, now: Duration) -> bool {
        self.synack_at.is_none()
            && (self.syn_count >= 3
                || now.saturating_sub(self.first_syn) >= Duration::from_secs(12))
    }

    /// Возвращает true для коррелированного connect-RST.
    #[must_use]
    pub fn is_correlated_refusal(&self) -> bool {
        self.connect_rst_at.is_some() && self.synack_at.is_none()
    }

    /// Возвращает true, если попытка завершена успешным SYN-ACK.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.synack_at.is_some()
    }
}

/// Ограниченная таблица SYN-попыток по адресам.
#[derive(Debug, Default)]
pub struct AttemptTable {
    attempts: HashMap<FlowKey, (Ipv4Addr, TcpAttempt)>,
    capacity: usize,
    per_ip_capacity: usize,
    ttl: Duration,
}

impl AttemptTable {
    /// Создаёт таблицу со значениями по умолчанию.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_ATTEMPTS_CAPACITY,
            DEFAULT_ATTEMPTS_PER_IP,
            DEFAULT_ATTEMPT_TTL,
        )
    }

    /// Создаёт таблицу с явными границами.
    #[must_use]
    pub fn with_limits(capacity: usize, per_ip_capacity: usize, ttl: Duration) -> Self {
        Self {
            attempts: HashMap::new(),
            capacity,
            per_ip_capacity,
            ttl,
        }
    }

    /// Возвращает попытку addr/flow, создавая её при необходимости.
    pub fn attempt_mut(
        &mut self,
        flow: FlowKey,
        ip: Ipv4Addr,
        now: Duration,
    ) -> Option<&mut TcpAttempt> {
        self.prune(now);
        if !self.attempts.contains_key(&flow) {
            let count = self
                .attempts
                .values()
                .filter(|(key_ip, _)| *key_ip == ip)
                .count();
            if count >= self.per_ip_capacity {
                self.evict_one_of(ip);
            }
            if self.attempts.len() >= self.capacity {
                self.evict_globally();
            }
        }
        let entry = self
            .attempts
            .entry(flow)
            .or_insert_with(|| (ip, TcpAttempt::default()));
        Some(&mut entry.1)
    }

    /// Возвращает true, если доля коррелированных отказов по адресу высока.
    #[must_use]
    pub fn tcp_failing(&self, ip: Ipv4Addr, now: Duration) -> bool {
        let mut attempts = 0u32;
        let mut failures = 0u32;
        for (key_ip, attempt) in self.attempts.values() {
            if *key_ip != ip || now.saturating_sub(attempt.first_syn) >= self.ttl {
                continue;
            }
            attempts = attempts.saturating_add(1);
            if attempt.is_correlated_refusal() || attempt.is_blackhole(now) {
                failures = failures.saturating_add(1);
            }
        }
        attempts >= TCP_FAILING_MIN_ATTEMPTS && failures * 2 >= attempts
    }

    /// Удаляет истёкшие попытки.
    pub fn prune(&mut self, now: Duration) {
        let ttl = self.ttl;
        self.attempts
            .retain(|_, (_, attempt)| now.saturating_sub(attempt.last_syn) < ttl);
    }

    /// Возвращает число попыток (для тестов и status).
    #[must_use]
    pub fn len(&self) -> usize {
        self.attempts.len()
    }

    /// Возвращает true, если таблица пуста.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attempts.is_empty()
    }

    fn evict_one_of(&mut self, ip: Ipv4Addr) {
        let victim = self
            .attempts
            .iter()
            .filter(|(_, (key_ip, _))| *key_ip == ip)
            .min_by_key(|(_, (_, attempt))| (attempt.is_established(), attempt.last_syn))
            .map(|(flow, _)| *flow);
        if let Some(flow) = victim {
            self.attempts.remove(&flow);
        }
    }

    fn evict_globally(&mut self) {
        let victim = self
            .attempts
            .iter()
            .min_by_key(|(_, (_, attempt))| (attempt.is_established(), attempt.last_syn))
            .map(|(flow, _)| *flow);
        if let Some(flow) = victim {
            self.attempts.remove(&flow);
        }
    }
}

/// Свидетельство одного SNI на адресе.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SniEvidence {
    /// Время первого наблюдения.
    pub first_seen: Duration,
    /// Injector-RST до ServerHello.
    pub injector_before_hello: bool,
    /// Fatal certificate-family alert (MITM).
    pub certificate_failure: bool,
    /// Был ServerHello.
    pub server_hello: bool,
}

/// Свидетельства хостов по адресам.
#[derive(Debug, Default)]
pub struct SniTable {
    hosts: HashMap<Ipv4Addr, BTreeMap<DomainName, SniEvidence>>,
    last_healthy: HashMap<Ipv4Addr, Duration>,
    per_ip_capacity: usize,
}

impl SniTable {
    /// Создаёт таблицу со значением по умолчанию.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_SNI_PER_IP)
    }

    /// Создаёт таблицу с явным лимитом хостов на адрес.
    #[must_use]
    pub fn with_limit(per_ip_capacity: usize) -> Self {
        Self {
            hosts: HashMap::new(),
            last_healthy: HashMap::new(),
            per_ip_capacity,
        }
    }

    /// Учитывает Healthy на адресе для guard'а Intercepted.
    pub fn note_healthy(&mut self, ip: Ipv4Addr, now: Duration) {
        self.last_healthy.insert(ip, now);
    }

    /// Обновляет свидетельство хоста: ServerHello, pre-hello injector-RST или
    /// fatal certificate alert.
    pub fn note(
        &mut self,
        ip: Ipv4Addr,
        host: DomainName,
        server_hello: bool,
        injector_before_hello: bool,
        certificate_failure: bool,
        now: Duration,
    ) {
        if !self
            .hosts
            .get(&ip)
            .is_some_and(|hosts| hosts.contains_key(&host))
        {
            let full = self
                .hosts
                .get(&ip)
                .is_some_and(|hosts| hosts.len() >= self.per_ip_capacity);
            if full {
                self.evict_oldest(ip);
            }
        }
        let hosts = self.hosts.entry(ip).or_default();
        let entry = hosts.entry(host).or_insert(SniEvidence {
            first_seen: now,
            ..SniEvidence::default()
        });
        if server_hello {
            entry.server_hello = true;
        }
        if injector_before_hello && !entry.server_hello {
            entry.injector_before_hello = true;
        }
        if certificate_failure {
            entry.certificate_failure = true;
        }
    }

    /// Возвращает true, если на адресе ≥4 хоста с injector-признаком.
    #[must_use]
    pub fn intercepted(&self, ip: Ipv4Addr, now: Duration) -> bool {
        let healthy_recent = self
            .last_healthy
            .get(&ip)
            .is_some_and(|at| now.saturating_sub(*at) < DEFAULT_VERDICT_WINDOW);
        if healthy_recent {
            return false;
        }
        self.hosts.get(&ip).is_some_and(|hosts| {
            hosts
                .values()
                .filter(|evidence| {
                    let failure = evidence.certificate_failure
                        || (evidence.injector_before_hello && !evidence.server_hello);
                    failure && now.saturating_sub(evidence.first_seen) < DEFAULT_VERDICT_WINDOW
                })
                .count()
                >= 4
        })
    }

    fn evict_oldest(&mut self, ip: Ipv4Addr) {
        if let Some(hosts) = self.hosts.get_mut(&ip) {
            let oldest = hosts
                .iter()
                .min_by_key(|(_, evidence)| evidence.first_seen)
                .map(|(host, _)| host.clone());
            if let Some(host) = oldest {
                hosts.remove(&host);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strategy(name: &str) -> StrategyId {
        StrategyId::new(name)
    }

    fn flow(port: u16) -> FlowKey {
        FlowKey::new(
            "192.0.2.10".parse().expect("client ip"),
            "198.51.100.20".parse().expect("server ip"),
            port,
            443,
            adpi_model::Protocol::Tcp,
        )
    }

    fn host(name: &str) -> DomainName {
        DomainName::parse(name).expect("host")
    }

    #[test]
    fn healthy_is_latched_at_the_byte_threshold_and_not_revoked() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_000, Duration::ZERO);
        conn.synack_seen = true;
        conn.server_hello = true;
        assert_eq!(conn.add_bytes(16 * 1024, Duration::from_secs(1)), None);
        assert_eq!(
            conn.add_bytes(16 * 1024, Duration::from_secs(2)),
            Some(Verdict::Healthy)
        );
        assert_eq!(conn.add_bytes(1024, Duration::from_secs(3)), None);
        assert_eq!(conn.verdict, Some(Verdict::Healthy));
    }

    #[test]
    fn a_preconnect_fin_is_not_healthy() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_001, Duration::ZERO);
        conn.synack_seen = true;
        conn.server_hello = true;
        assert_eq!(conn.close_by_fin(Duration::from_secs(1)), None);
        conn.client_payload = true;
        conn.bytes = 1;
        assert_eq!(
            conn.close_by_fin(Duration::from_secs(2)),
            Some(Verdict::Healthy)
        );
    }

    #[test]
    fn a_negative_verdict_needs_two_ports_in_the_window() {
        let mut ev = StrategyEvidence::default();
        assert_eq!(
            ev.record_failure(40_000, Verdict::TlsFailing, Duration::ZERO),
            None
        );
        assert_eq!(
            ev.record_failure(40_001, Verdict::TlsFailing, Duration::from_secs(1)),
            Some(Verdict::TlsFailing)
        );
        assert!(ev.is_banned(Duration::from_secs(2)));
    }

    #[test]
    fn a_recent_healthy_blocks_a_failure_verdict() {
        let mut ev = StrategyEvidence::default();
        ev.record_healthy(Duration::ZERO);
        assert_eq!(
            ev.record_failure(40_000, Verdict::TlsFailing, Duration::from_secs(1)),
            None
        );
        assert_eq!(
            ev.record_failure(40_001, Verdict::TlsFailing, Duration::from_secs(2)),
            None
        );
    }

    #[test]
    fn failed_ports_age_out_of_the_sliding_window() {
        let mut ev = StrategyEvidence::default();
        ev.record_failure(40_000, Verdict::TlsFailing, Duration::ZERO);
        assert_eq!(
            ev.record_failure(40_001, Verdict::TlsFailing, DEFAULT_VERDICT_WINDOW),
            None
        );
    }

    #[test]
    fn tcp_failing_needs_a_syn_attempt_and_a_share_of_failures() {
        let mut table = AttemptTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        for port in 0..4u16 {
            let f = flow(40_010 + port);
            let attempt = table.attempt_mut(f, ip, Duration::ZERO).expect("attempt");
            attempt.observe_syn(10 + u32::from(port), Duration::ZERO);
            attempt.connect_rst_at = Some(Duration::from_millis(5));
        }
        assert!(table.tcp_failing(ip, Duration::from_secs(1)));
    }

    #[test]
    fn tcp_failing_ignores_attempts_with_synack() {
        let mut table = AttemptTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 21);
        for port in 0..4u16 {
            let f = flow(40_020 + port);
            let attempt = table.attempt_mut(f, ip, Duration::ZERO).expect("attempt");
            attempt.observe_syn(20 + u32::from(port), Duration::ZERO);
            attempt.synack_at = Some(Duration::from_millis(2));
        }
        assert!(!table.tcp_failing(ip, Duration::from_secs(1)));
    }

    #[test]
    fn attempt_caps_are_bounded_per_address() {
        let mut table = AttemptTable::with_limits(64, 4, DEFAULT_ATTEMPT_TTL);
        let ip = Ipv4Addr::new(198, 51, 100, 22);
        for port in 0..10u16 {
            let f = flow(40_100 + port);
            table
                .attempt_mut(f, ip, Duration::from_secs(u64::from(port)))
                .expect("attempt");
        }
        assert!(table.len() <= 4);
    }

    #[test]
    fn intercepted_counts_pre_hello_resets_and_fatal_certificate_alerts() {
        let mut pre_hello = SniTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 23);
        for index in 0..4 {
            pre_hello.note(
                ip,
                host(&format!("h{index}.example")),
                false,
                true,
                false,
                Duration::ZERO,
            );
        }
        assert!(pre_hello.intercepted(ip, Duration::from_secs(1)));

        // MITM: ServerHello + fatal certificate alert на четырёх хостах.
        let mut forged = SniTable::new();
        let forged_ip = Ipv4Addr::new(198, 51, 100, 24);
        for index in 0..4 {
            forged.note(
                forged_ip,
                host(&format!("c{index}.example")),
                true,
                false,
                true,
                Duration::ZERO,
            );
        }
        assert!(forged.intercepted(forged_ip, Duration::from_secs(1)));

        // Server-origin на четырёх хостах — outage, не перехват.
        let mut server_only = SniTable::new();
        let outage_ip = Ipv4Addr::new(198, 51, 100, 25);
        for index in 0..4 {
            server_only.note(
                outage_ip,
                host(&format!("s{index}.example")),
                true,
                false,
                false,
                Duration::ZERO,
            );
        }
        assert!(!server_only.intercepted(outage_ip, Duration::from_secs(1)));
    }

    #[test]
    fn a_fresh_healthy_on_the_ip_suppresses_intercepted() {
        let mut table = SniTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 26);
        for index in 0..4 {
            table.note(
                ip,
                host(&format!("h{index}.example")),
                false,
                true,
                false,
                Duration::ZERO,
            );
        }
        table.note_healthy(ip, Duration::from_secs(1));
        assert!(!table.intercepted(ip, Duration::from_secs(2)));
        let later = DEFAULT_VERDICT_WINDOW + Duration::from_secs(1);
        for index in 0..4 {
            table.note(
                ip,
                host(&format!("g{index}.example")),
                false,
                true,
                false,
                later,
            );
        }
        assert!(table.intercepted(ip, later + Duration::from_secs(1)));
    }

    #[test]
    fn a_latched_negative_survives_a_fresh_healthy() {
        let mut ev = StrategyEvidence::default();
        assert_eq!(
            ev.record_failure(40_000, Verdict::TlsFailing, Duration::ZERO),
            None
        );
        assert_eq!(
            ev.record_failure(40_001, Verdict::TlsFailing, Duration::from_secs(1)),
            Some(Verdict::TlsFailing)
        );
        ev.record_healthy(Duration::from_secs(2));
        assert!(ev.is_banned(Duration::from_secs(3)));
        assert_eq!(
            ev.verdict,
            Some((Verdict::TlsFailing, Duration::from_secs(1)))
        );
    }

    #[test]
    fn a_fresh_healthy_does_not_guard_throttled() {
        let mut ev = StrategyEvidence::default();
        ev.record_healthy(Duration::ZERO);
        assert_eq!(
            ev.record_failure(40_000, Verdict::Throttled, Duration::from_secs(1)),
            None
        );
        assert_eq!(
            ev.record_failure(40_001, Verdict::Throttled, Duration::from_secs(2)),
            Some(Verdict::Throttled)
        );
    }

    #[test]
    fn synack_attempts_stay_in_the_tcp_failing_denominator() {
        let mut table = AttemptTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 27);
        for port in 0..2u16 {
            let attempt = table
                .attempt_mut(flow(40_030 + port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(30 + u32::from(port), Duration::ZERO);
            attempt.connect_rst_at = Some(Duration::from_millis(5));
        }
        for port in 2..4u16 {
            let attempt = table
                .attempt_mut(flow(40_030 + port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(30 + u32::from(port), Duration::ZERO);
            attempt.synack_at = Some(Duration::from_millis(2));
        }
        // 2 отказа из 4 попыток: успешные SYN-ACK остаются в знаменателе.
        assert!(table.tcp_failing(ip, Duration::from_secs(1)));
    }

    #[test]
    fn a_negative_is_issued_after_a_healthy_leaves_the_window() {
        let mut ev = StrategyEvidence::default();
        ev.record_healthy(Duration::ZERO);
        let after_window = DEFAULT_VERDICT_WINDOW + Duration::from_secs(1);
        assert_eq!(
            ev.record_failure(40_040, Verdict::TlsFailing, after_window),
            None
        );
        assert_eq!(
            ev.record_failure(
                40_041,
                Verdict::TlsFailing,
                after_window + Duration::from_secs(1)
            ),
            Some(Verdict::TlsFailing)
        );
    }
}
