//! Чистая модель вердиктов и свидетельств P2.
//!
//! Модуль не принимает решений и не ходит в сеть: он хранит и ограничивает
//! свидетельства, а правила вердиктов выражены методами. Проводка событий
//! pipeline и селектор — следующий шаг; здесь только данные, пороги и тесты.
//! Семантика вердиктов задана правилами этого модуля; пороги фиксируют тесты ниже.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_model::{DomainName, FlowKey, StrategyId};

use crate::rules::RuleKey;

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

/// Повторов клиентского сегмента, после которых stall считается доказанным.
///
/// Одна ретрансмиссия — обычная потеря на пути; Throttled требует исчерпания.
pub const STALL_RETRANSMITS: u8 = 2;

/// Окно накопления повторов: более старые не складываются с новыми.
pub const STALL_RETRANSMIT_WINDOW: Duration = Duration::from_secs(10);

/// Максимум потоков, которые помнят свой Hello для detect.late_event.
pub const RECENT_HELLOS_CAPACITY: usize = 8_192;

/// Окно оценки goodput для стриминговых соединений.
pub const GOODPUT_WINDOW: Duration = Duration::from_secs(3);

/// Минимальный объём серверных байт за окно для TCP, чтобы зафиксировать goodput.
pub const GOODPUT_MIN_BYTES_TCP: u64 = 200 * 1024;

/// Минимальный объём серверных байт за окно для QUIC, чтобы зафиксировать goodput.
pub const GOODPUT_MIN_BYTES_QUIC: u64 = 16 * 1024;

/// Доля от пикового goodput, ниже которой считается обвал (`own_collapse`).
pub const GOODPUT_COLLAPSE_RATIO: f64 = 0.25;

/// Абсолютный порог скорости (байт/с), ниже которого возможен `own_collapse`.
pub const GOODPUT_COLLAPSE_BYTES_PER_SEC: u64 = 100 * 1024;

/// Машинная метка вердикта DPI-редиректа HTTP 302/307.
pub const DPI_REDIRECT_LABEL: &str = "dpi_redirect";

/// Транспорт для выбора порога байт в goodput-судье.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoodputTransport {
    /// TCP-поток (порог 200 КБ за окно).
    Tcp,
    /// QUIC-поток (порог 16 КБ за окно).
    Quic,
}

impl GoodputTransport {
    /// Минимальное число серверных байт за окно для обновления пика goodput.
    #[must_use]
    pub const fn min_bytes(self) -> u64 {
        match self {
            Self::Tcp => GOODPUT_MIN_BYTES_TCP,
            Self::Quic => GOODPUT_MIN_BYTES_QUIC,
        }
    }
}

/// Результат оценки окна goodput.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoodputOutcome {
    /// Окно ещё не набрало [`GOODPUT_WINDOW`].
    InsufficientWindow,
    /// Клиент ничего не отправлял в окне: пауза пользователя, не троттлинг.
    ClientPaused,
    /// В окне набрано достаточно байт, обвала нет.
    Healthy {
        /// Скорость сервера за окно, байт/с.
        bps: u64,
    },
    /// Данных меньше порога транспорта, но обвала относительно пика нет.
    BelowThreshold {
        /// Скорость сервера за окно, байт/с.
        bps: u64,
    },
    /// Зафиксирован обвал скорости (`< 25%` от пика и `< 100 КБ/с`).
    OwnCollapse {
        /// Текущая скорость за окно, байт/с.
        current_bps: u64,
        /// Исторический пик скорости потока, байт/с.
        peak_bps: u64,
        /// Последняя известная скорость альтернативы, если есть.
        alternative_bps: Option<u64>,
        /// true, если нужен decisive-переход на альтернативу.
        decisive: bool,
    },
}

/// Чистый goodput-судья для одного стримингового соединения.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoodputJudge {
    transport: GoodputTransport,
    window_start: Duration,
    server_bytes: u64,
    client_bytes: u64,
    peak_bps: u64,
    last_rate_bps: u64,
}

impl GoodputJudge {
    /// Создаёт судью для указанного транспорта в момент `now`.
    #[must_use]
    pub const fn new(transport: GoodputTransport, now: Duration) -> Self {
        Self {
            transport,
            window_start: now,
            server_bytes: 0,
            client_bytes: 0,
            peak_bps: 0,
            last_rate_bps: 0,
        }
    }

    /// Возвращает транспорт судьи.
    #[must_use]
    pub const fn transport(&self) -> GoodputTransport {
        self.transport
    }

    /// Возвращает наибольшую зафиксированную скорость (байт/с).
    #[must_use]
    pub const fn peak_bps(&self) -> u64 {
        self.peak_bps
    }

    /// Возвращает скорость последнего завершённого активного окна (байт/с).
    #[must_use]
    pub const fn last_rate_bps(&self) -> u64 {
        self.last_rate_bps
    }

    /// Добавляет серверные и клиентские байты текущего окна.
    pub fn add_bytes(&mut self, server_bytes: u64, client_bytes: u64) {
        self.server_bytes = self.server_bytes.saturating_add(server_bytes);
        self.client_bytes = self.client_bytes.saturating_add(client_bytes);
    }

    /// Оценивает окно к моменту `now`, при необходимости сравнивая с альтернативой.
    pub fn evaluate(
        &mut self,
        now: Duration,
        alternative_last_rate: Option<u64>,
    ) -> GoodputOutcome {
        let elapsed = now.saturating_sub(self.window_start);
        if elapsed < GOODPUT_WINDOW {
            return GoodputOutcome::InsufficientWindow;
        }

        let server_bytes = self.server_bytes;
        let client_bytes = self.client_bytes;
        self.window_start = now;
        self.server_bytes = 0;
        self.client_bytes = 0;

        // Пауза пользователя: клиент не отправлял байт в этом окне.
        if client_bytes == 0 {
            return GoodputOutcome::ClientPaused;
        }

        let elapsed_secs = elapsed.as_secs_f64();
        let bps = if elapsed_secs > 0.0 {
            (server_bytes as f64 / elapsed_secs) as u64
        } else {
            0
        };
        self.last_rate_bps = bps;

        if server_bytes >= self.transport.min_bytes() {
            self.peak_bps = self.peak_bps.max(bps);
        }

        let collapsed = self.peak_bps > 0
            && (bps as f64) < (self.peak_bps as f64) * GOODPUT_COLLAPSE_RATIO
            && bps < GOODPUT_COLLAPSE_BYTES_PER_SEC;
        if collapsed {
            let decisive = alternative_last_rate.is_none_or(|alt| alt > bps);
            return GoodputOutcome::OwnCollapse {
                current_bps: bps,
                peak_bps: self.peak_bps,
                alternative_bps: alternative_last_rate,
                decisive,
            };
        }

        if server_bytes >= self.transport.min_bytes() {
            GoodputOutcome::Healthy { bps }
        } else {
            GoodputOutcome::BelowThreshold { bps }
        }
    }
}

/// Запись о DPI-подмене через HTTP-редирект 302/307.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpiRedirect {
    /// HTTP-статус ответа (`302` или `307`).
    pub status: u16,
    /// Значение заголовка `Location`.
    pub location: String,
}

impl DpiRedirect {
    /// Создаёт запись о DPI-редиректе, проверяя статус `302`/`307` и непустой `Location`.
    #[must_use]
    pub fn new(status: u16, location: impl Into<String>) -> Option<Self> {
        if !matches!(status, 302 | 307) {
            return None;
        }
        let location = location.into();
        if location.trim().is_empty() || location.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        Some(Self { status, location })
    }

    /// Возвращает машинную метку вердикта для selector/status.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        DPI_REDIRECT_LABEL
    }
}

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
    /// Свойство IP: клиентские certificate-alert на нескольких хостах.
    ///
    /// Не хранится в endpoint стратегии: это состояние адреса, которое
    /// возвращается только в момент перехода и читается через
    /// VerdictState::intercepted.
    Intercepted,
    /// DPI-подмена через HTTP-редирект 302/307.
    DpiRedirect,
}

impl Verdict {
    /// Возвращает true для всех вердиктов, кроме Healthy.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        !matches!(self, Self::Healthy)
    }
}

/// Идентичность защёлкнутого негативного вердикта потока.
///
/// Controller получает её только на редком пути вердикта, поэтому клонирование
/// ключа правила и стратегии здесь допустимо: горячий путь пакетов не платит
/// за уведомление.
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictBan {
    /// Ключ правила: точный хост или IPv4-правило.
    pub rule: RuleKey,
    /// IPv4-адрес endpoint'а.
    pub ip: Ipv4Addr,
    /// Стратегия, которую банит вердикт.
    pub strategy: StrategyId,
}

/// Происхождение RST после ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RstOrigin {
    /// Инжектор ближе к клиенту минимум на пять хопов.
    Injector,
    /// Совпадает с серверным путём (или fake долетел до сервера).
    Server,
    /// TTL ровно равен начальному: локальная инъекция (AV/firewall/WFP/service).
    Local,
    /// Уверенной оценки нет.
    Unknown,
}

/// Итог учёта клиентского app-data в соединении.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientDataOutcome {
    /// Сегмент целиком повторяет уже учтённый диапазон.
    pub retransmit: bool,
}

/// Итог события клиентского app-data для стратегии.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientPayloadOutcome {
    /// Первый переход соединения в client_payload.
    pub first_payload: bool,
    /// Вердикт, если ретрансмиссия после payload доказала stall.
    pub verdict: Option<Verdict>,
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
    /// Клиент отправил app-data (не Finished).
    pub client_payload: bool,
    /// Накопленные клиентские app-data байты после ServerHello.
    pub client_app_bytes: u64,
    /// Число клиентских app-data записей после ServerHello.
    pub client_app_records: u8,
    /// Наибольший конец уже учтённого клиентского app-data по TCP seq.
    ///
    /// Нужен, чтобы ретрансмиссия того же record не считалась вторым
    /// отдельным record: иначе повторный Finished давал бы client_payload.
    client_app_seq_end: Option<u32>,
    /// Начало учтённого окна клиентских app-data по TCP seq.
    ///
    /// Нужно, чтобы отличить ретрансмиссию (сегмент целиком внутри окна) от
    /// пришедшего не по порядку начала записи: без начала окна голова
    /// разрезанного запроса выглядела бы повтором.
    client_app_seq_start: Option<u32>,
    /// Сколько раз клиент повторил уже учтённый сегмент.
    ///
    /// Одна ретрансмиссия — обычная потеря на пути. Throttled требует
    /// исчерпания: ≥2 повтора на поток в окне STALL_RETRANSMIT_WINDOW.
    client_stall_retransmits: u8,
    /// Момент последнего повтора: старые повторы не накапливаются.
    last_stall_retransmit_at: Option<Duration>,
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
            client_app_bytes: 0,
            client_app_records: 0,
            client_app_seq_end: None,
            client_app_seq_start: None,
            client_stall_retransmits: 0,
            last_stall_retransmit_at: None,
            alert: false,
            rst_origin: None,
            verdict: None,
            last_seen: now,
        }
    }

    /// Учитывает клиентский app-data после ServerHello.
    ///
    /// TLS 1.3 шифрует handshake, поэтому Finished тоже идёт record type 23.
    /// Один маленький record — это Finished, а не запрос: payload появляется
    /// при ≥256 байт или втором отдельном app-data record (сжатые HPACK-h2
    /// заголовки могут быть короче 256 байт).
    pub fn add_client_app_data(
        &mut self,
        seq: u32,
        bytes: usize,
        now: Duration,
    ) -> ClientDataOutcome {
        self.last_seen = now;
        let Ok(len) = u32::try_from(bytes) else {
            return ClientDataOutcome::default();
        };
        let end = seq.wrapping_add(len);
        let Some(prev_end) = self.client_app_seq_end else {
            self.client_app_seq_start = Some(seq);
            self.client_app_seq_end = Some(end);
            self.client_app_records = 1;
            self.client_app_bytes = u64::from(len);
            if self.client_app_bytes >= 256 {
                self.client_payload = true;
            }
            return ClientDataOutcome::default();
        };
        let prev_start = self.client_app_seq_start.unwrap_or(prev_end);
        // Границы окна в модульной арифметике: значения интерпретируются как
        // смещения относительно начала и конца уже учтённого диапазона.
        let seq_from_start = seq.wrapping_sub(prev_start) as i32;
        let end_from_start = end.wrapping_sub(prev_start) as i32;
        let seq_from_end = seq.wrapping_sub(prev_end) as i32;
        let end_from_end = end.wrapping_sub(prev_end) as i32;

        // Сегмент целиком внутри окна — ретрансмиссия, а не новые данные.
        if seq_from_start >= 0 && end_from_end <= 0 {
            let window = self
                .last_stall_retransmit_at
                .is_none_or(|at| now.saturating_sub(at) <= STALL_RETRANSMIT_WINDOW);
            self.client_stall_retransmits = if window {
                self.client_stall_retransmits.saturating_add(1)
            } else {
                1
            };
            self.last_stall_retransmit_at = Some(now);
            return ClientDataOutcome { retransmit: true };
        }

        let added = if seq_from_end >= 0 {
            // Сегмент начинается на границе окна или позже: это новый record
            // (или разрыв). Разрыв не досчитывается как байты.
            self.client_app_records = self.client_app_records.saturating_add(1);
            self.client_app_seq_end = Some(end);
            len
        } else if end_from_start <= 0 {
            // Сегмент целиком перед окном: начало записи пришло не по
            // порядку. Это новые данные, а не повтор.
            self.client_app_records = self.client_app_records.saturating_add(1);
            self.client_app_seq_start = Some(seq);
            len
        } else if seq_from_start >= 0 {
            // Начался внутри окна и продолжается за его концом: хвост
            // пересобранной записи, новый record не открывается.
            self.client_app_seq_end = Some(end);
            end_from_end as u32
        } else if end_from_end <= 0 {
            // Начался раньше окна и закончился внутри него: головная часть
            // записи, пришедшая не по порядку. Новые байты — только до начала
            // окна; конец окна не откатывается.
            self.client_app_records = self.client_app_records.saturating_add(1);
            self.client_app_seq_start = Some(seq);
            prev_start.wrapping_sub(seq)
        } else {
            // Накрывает окно целиком: учитываются и голова до начала окна,
            // и хвост за концом.
            self.client_app_seq_start = Some(seq);
            self.client_app_seq_end = Some(end);
            prev_start
                .wrapping_sub(seq)
                .saturating_add(end.wrapping_sub(prev_end))
        };
        self.client_app_bytes = self.client_app_bytes.saturating_add(u64::from(added));
        if self.client_app_bytes >= 256 || self.client_app_records >= 2 {
            self.client_payload = true;
        }
        ClientDataOutcome::default()
    }

    /// Возвращает true, когда у потока есть SYN-ACK и TLS-вердикт допустим.
    ///
    /// Поток без наблюдённого SYN-ACK (служба стартовала при живых
    /// соединениях) даёт исходы только в `detect.*`, не в TlsFailing.
    #[must_use]
    pub const fn can_fail_tls(&self) -> bool {
        self.synack_seen
    }

    /// Учитывает серверные байты; возвращает Healthy при пересечении порога.
    pub fn add_bytes(&mut self, bytes: usize, now: Duration) -> Option<Verdict> {
        self.last_seen = now;
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        // Alert не отменяет уже доказанную пропускную способность: 32 КиБ
        // прошли, поток рабочий. Условие "без alert" относится к clean FIN.
        if self.bytes >= HEALTHY_BYTES && self.server_hello && self.synack_seen {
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
    /// Порты TLS-провалов в окне.
    tls_fail_ports: BTreeMap<u16, Duration>,
    /// Порты уверенных injector-RST в окне.
    injector_fail_ports: BTreeMap<u16, Duration>,
    /// Порты stall-провалов в окне.
    throttle_fail_ports: BTreeMap<u16, Duration>,
    /// Порты DPI-редиректов HTTP 302/307 в окне.
    dpi_redirect_fail_ports: BTreeMap<u16, Duration>,
    /// Вид последнего провала.
    pub last_fail_kind: Option<Verdict>,
    /// Выданный вердикт стратегии.
    pub verdict: Option<(Verdict, Duration)>,
    /// До какого момента стратегия забанена.
    pub banned_until: Option<Duration>,
    /// Причина бана.
    pub ban_reason: Option<Verdict>,
    /// Когда стратегия последний раз получала свидетельство (для вытеснения).
    last_seen: Duration,
}

impl StrategyEvidence {
    /// Учитывает Healthy стратегии.
    ///
    /// Свежий Healthy обновляет окно guard'а, но не снимает уже защёлкнутый
    /// негатив: ban держится до TTL, иначе успех старых потоков после смены
    /// стирал бы ban и получался flapping.
    pub fn record_healthy(&mut self, now: Duration) {
        self.last_seen = self.last_seen.max(now);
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
        self.last_seen = self.last_seen.max(now);
        if self.is_banned(now) {
            return None;
        }
        self.prune_window(now);
        let ports = match kind {
            Verdict::TlsFailing => &mut self.tls_fail_ports,
            Verdict::InjectedReset => &mut self.injector_fail_ports,
            Verdict::Throttled => &mut self.throttle_fail_ports,
            Verdict::DpiRedirect => &mut self.dpi_redirect_fail_ports,
            // IP-вердикт не является свидетельством стратегии.
            Verdict::Intercepted | Verdict::Healthy => return None,
        };
        ports.insert(port, now);
        self.last_fail_kind = Some(kind);
        let healthy_recent = self
            .last_healthy_at
            .is_some_and(|at| now.saturating_sub(at) < DEFAULT_VERDICT_WINDOW);
        // Guard смешанных свидетельств не применяется к Throttled: мелкие
        // успехи не опровергают троттлинг больших потоков.
        let guarded = healthy_recent
            && matches!(
                kind,
                Verdict::TlsFailing | Verdict::InjectedReset | Verdict::DpiRedirect
            );
        if ports.len() < MIN_FAILED_PORTS || guarded {
            return None;
        }
        self.verdict = Some((kind, now));
        if kind.is_negative() {
            self.banned_until = Some(now.saturating_add(DEFAULT_VERDICT_TTL));
            self.ban_reason = Some(kind);
        }
        Some(kind)
    }

    /// Учитывает RST с известным происхождением.
    ///
    /// `unknown` post-hello RST — обычный сброс после hello: TCP-вину уже
    /// сняла SYN→RST корреляция, поэтому он кормит TlsFailing. `local` —
    /// локальная инъекция — не кормит ничего.
    pub fn note_rst(&mut self, port: u16, origin: RstOrigin, now: Duration) -> Option<Verdict> {
        match origin {
            RstOrigin::Injector => self.record_failure(port, Verdict::InjectedReset, now),
            RstOrigin::Server | RstOrigin::Unknown => {
                self.record_failure(port, Verdict::TlsFailing, now)
            }
            RstOrigin::Local => None,
        }
    }

    /// Возвращает число портов с провалом в окне.
    #[must_use]
    pub fn failed_ports(&self, now: Duration) -> usize {
        [
            &self.tls_fail_ports,
            &self.injector_fail_ports,
            &self.throttle_fail_ports,
            &self.dpi_redirect_fail_ports,
        ]
        .into_iter()
        .flat_map(|ports| ports.values())
        .filter(|at| now.saturating_sub(**at) < DEFAULT_VERDICT_WINDOW)
        .count()
    }

    /// Возвращает true, если стратегия забанена.
    #[must_use]
    pub fn is_banned(&self, now: Duration) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    fn prune_window(&mut self, now: Duration) {
        for ports in [
            &mut self.tls_fail_ports,
            &mut self.injector_fail_ports,
            &mut self.throttle_fail_ports,
            &mut self.dpi_redirect_fail_ports,
        ] {
            ports.retain(|_, at| now.saturating_sub(*at) < DEFAULT_VERDICT_WINDOW);
            while ports.len() > 4 {
                let oldest = ports
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(port, _)| *port);
                if let Some(port) = oldest {
                    ports.remove(&port);
                } else {
                    break;
                }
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
    /// TTL наблюдённого SYN-ACK (вход классификации RST).
    pub synack_ttl: Option<u8>,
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
#[derive(Debug)]
pub struct AttemptTable {
    attempts: HashMap<FlowKey, (Ipv4Addr, TcpAttempt)>,
    /// Индекс по адресу: tcp_failing сканирует только попытки этого IP, а не
    /// всю таблицу на каждом решении.
    by_ip: HashMap<Ipv4Addr, BTreeSet<FlowKey>>,
    /// Когда таблица последний раз прореживалась.
    last_prune: Option<Duration>,
    capacity: usize,
    per_ip_capacity: usize,
    ttl: Duration,
}

impl Default for AttemptTable {
    fn default() -> Self {
        Self::new()
    }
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
            by_ip: HashMap::new(),
            last_prune: None,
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
            let count = self.by_ip.get(&ip).map_or(0, BTreeSet::len);
            if count >= self.per_ip_capacity {
                self.evict_one_of(ip);
            }
            if self.attempts.len() >= self.capacity {
                self.evict_globally();
            }
        }
        self.by_ip.entry(ip).or_default().insert(flow);
        let entry = self
            .attempts
            .entry(flow)
            .or_insert_with(|| (ip, TcpAttempt::default()));
        Some(&mut entry.1)
    }

    /// Возвращает попытку потока без создания записи.
    #[must_use]
    pub fn get(&self, flow: &FlowKey) -> Option<&TcpAttempt> {
        self.attempts.get(flow).map(|(_, attempt)| attempt)
    }

    /// Возвращает true, если доля коррелированных отказов по адресу высока.
    #[must_use]
    pub fn tcp_failing(&self, ip: Ipv4Addr, now: Duration) -> bool {
        let mut attempts = 0u32;
        let mut failures = 0u32;
        let Some(flows) = self.by_ip.get(&ip) else {
            return false;
        };
        for flow in flows {
            let Some((_, attempt)) = self.attempts.get(flow) else {
                continue;
            };
            if now.saturating_sub(attempt.first_syn) >= self.ttl {
                continue;
            }
            attempts = attempts.saturating_add(1);
            if attempt.is_correlated_refusal() || attempt.is_blackhole(now) {
                failures = failures.saturating_add(1);
            }
        }
        attempts >= TCP_FAILING_MIN_ATTEMPTS && failures * 2 >= attempts
    }

    fn clear(&mut self) {
        self.attempts.clear();
        self.by_ip.clear();
        self.last_prune = None;
    }

    /// Удаляет истёкшие попытки.
    pub fn prune(&mut self, now: Duration) {
        // Прореживание на каждом SYN перебирало бы всю таблицу; раз в секунду
        // достаточно, а индекс пересобирается только когда что-то удалено.
        if self
            .last_prune
            .is_some_and(|at| now.saturating_sub(at) < Duration::from_secs(1))
        {
            return;
        }
        self.last_prune = Some(now);
        let before = self.attempts.len();
        let ttl = self.ttl;
        self.attempts
            .retain(|_, (_, attempt)| now.saturating_sub(attempt.last_syn) < ttl);
        if self.attempts.len() == before {
            return;
        }
        self.by_ip.clear();
        for (flow, (ip, _)) in &self.attempts {
            self.by_ip.entry(*ip).or_default().insert(*flow);
        }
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
            // Завершённые попытки вытесняются первыми: их вклад в
            // знаменатель уже учтён, а незавершённая ещё может стать успехом.
            .min_by_key(|(_, (_, attempt))| (!attempt.is_established(), attempt.last_syn))
            .map(|(flow, _)| *flow);
        if let Some(flow) = victim {
            if let Some((ip, _)) = self.attempts.remove(&flow) {
                if let Some(flows) = self.by_ip.get_mut(&ip) {
                    flows.remove(&flow);
                    if flows.is_empty() {
                        self.by_ip.remove(&ip);
                    }
                }
            }
        }
    }

    fn evict_globally(&mut self) {
        let victim = self
            .attempts
            .iter()
            .min_by_key(|(_, (_, attempt))| (!attempt.is_established(), attempt.last_syn))
            .map(|(flow, _)| *flow);
        if let Some(flow) = victim {
            if let Some((ip, _)) = self.attempts.remove(&flow) {
                if let Some(flows) = self.by_ip.get_mut(&ip) {
                    flows.remove(&flow);
                    if flows.is_empty() {
                        self.by_ip.remove(&ip);
                    }
                }
            }
        }
    }
}

/// Свидетельство одного SNI на адресе.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SniEvidence {
    /// Время первого наблюдения.
    pub first_seen: Duration,
    /// Клиент прислал fatal certificate-family alert (MITM/captive).
    pub certificate_failure: bool,
    /// Был ServerHello.
    pub server_hello: bool,
}

/// Свидетельства хостов по адресам.
#[derive(Debug)]
pub struct SniTable {
    hosts: HashMap<Ipv4Addr, BTreeMap<DomainName, SniEvidence>>,
    last_healthy: HashMap<Ipv4Addr, Duration>,
    per_ip_capacity: usize,
    capacity: usize,
    total: usize,
}

impl Default for SniTable {
    fn default() -> Self {
        Self::new()
    }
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
            capacity: DEFAULT_SNI_CAPACITY,
            total: 0,
        }
    }

    /// Учитывает Healthy на адресе для guard'а Intercepted.
    pub fn note_healthy(&mut self, ip: Ipv4Addr, now: Duration) {
        if !self.last_healthy.contains_key(&ip) && self.last_healthy.len() >= self.capacity {
            // Ограниченная карта: guard не должен расти от трафика.
            let victim = self
                .last_healthy
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(ip, _)| *ip);
            if let Some(ip) = victim {
                self.last_healthy.remove(&ip);
            }
        }
        self.last_healthy.insert(ip, now);
    }

    /// Обновляет свидетельство хоста: ServerHello или клиентский fatal
    /// certificate alert.
    ///
    /// Ширина injector-RST по адресу остаётся наблюдением (`detect.*`/status)
    /// и в Intercepted не входит: это штатная подпись SNI-блокировки.
    pub fn note(
        &mut self,
        ip: Ipv4Addr,
        host: DomainName,
        server_hello: bool,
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
            if self.total >= self.capacity {
                self.evict_globally();
            }
        }
        let hosts = self.hosts.entry(ip).or_default();
        let vacant = !hosts.contains_key(&host);
        let entry = hosts.entry(host).or_insert(SniEvidence {
            first_seen: now,
            ..SniEvidence::default()
        });
        if vacant {
            self.total = self.total.saturating_add(1);
        }
        if server_hello {
            entry.server_hello = true;
        }
        if certificate_failure {
            entry.certificate_failure = true;
        }
    }

    /// Возвращает true, если на адресе ≥4 хоста с injector-признаком.
    /// Окно для каждого SNI начинается с первого наблюдения имени.
    /// Последующие события, включая ошибки сертификата, его не продлевают.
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
                    evidence.certificate_failure
                        && now.saturating_sub(evidence.first_seen) < DEFAULT_VERDICT_WINDOW
                })
                .count()
                >= 4
        })
    }

    /// Удаляет записи старше окна вердиктов.
    pub fn prune(&mut self, now: Duration) {
        let window = DEFAULT_VERDICT_WINDOW;
        self.hosts.retain(|_, hosts| {
            hosts.retain(|_, evidence| now.saturating_sub(evidence.first_seen) < window);
            !hosts.is_empty()
        });
        self.last_healthy
            .retain(|_, at| now.saturating_sub(*at) < window);
        self.total = self.hosts.values().map(BTreeMap::len).sum();
    }

    fn evict_oldest(&mut self, ip: Ipv4Addr) {
        if let Some(hosts) = self.hosts.get_mut(&ip) {
            let oldest = hosts
                .iter()
                .min_by_key(|(_, evidence)| evidence.first_seen)
                .map(|(host, _)| host.clone());
            if let Some(host) = oldest {
                hosts.remove(&host);
                self.total = self.total.saturating_sub(1);
            }
        }
    }

    /// Вытесняет самый старый хост среди всех адресов.
    fn evict_globally(&mut self) {
        let victim = self
            .hosts
            .iter()
            .flat_map(|(ip, hosts)| {
                hosts
                    .iter()
                    .map(move |(host, evidence)| (*ip, host.clone(), evidence.first_seen))
            })
            .min_by_key(|(_, _, first_seen)| *first_seen)
            .map(|(ip, host, _)| (ip, host));
        if let Some((ip, host)) = victim {
            if let Some(hosts) = self.hosts.get_mut(&ip) {
                if hosts.remove(&host).is_some() {
                    self.total = self.total.saturating_sub(1);
                }
                if hosts.is_empty() {
                    self.hosts.remove(&ip);
                }
            }
        }
    }
}

/// TTL свидетельства соединения: совпадает с flow TTL P1 (600 с).
pub const DEFAULT_CONN_TTL: Duration = Duration::from_secs(600);

/// Максимум потоков на один endpoint.
pub const DEFAULT_CONNS_PER_ENDPOINT: usize = 8;

/// Глобальный максимум свидетельств соединений (4096 endpoint'ов по 8).
pub const DEFAULT_CONNS_CAPACITY: usize = 32_768;

/// Глобальный максимум хостов в таблице SNI (4096 адресов по 8).
pub const DEFAULT_SNI_CAPACITY: usize = 32_768;

/// Минимальный отрыв инжектора по хопам, чтобы считать его уверенным.
pub const INJECTOR_HOPS_MARGIN: u8 = 5;

/// Разумная граница числа хопов.
pub const MAX_HOPS: u8 = 32;

/// Начальные TTL семейств, по которым нормализуются наблюдения.
const INITIAL_TTLS: [u8; 3] = [64, 128, 255];

/// Переводит наблюдённый TTL в число хопов.
///
/// Берётся **наименьший** начальный TTL не меньше наблюдённого (64/128/255),
/// поэтому 120 и 55 относятся к разным семействам. Ноль хопов означает, что
/// пакет не проходил маршрутизаторов (локальная инъекция), а не инжектор на
/// дистанции. Значения вне 255 или с более чем [`MAX_HOPS`] хопами не
/// оцениваются.
#[must_use]
pub fn hops_from_ttl(ttl: u8) -> Option<u8> {
    let initial = INITIAL_TTLS.into_iter().find(|initial| *initial >= ttl)?;
    let hops = initial - ttl;
    (hops <= MAX_HOPS).then_some(hops)
}

/// Классифицирует происхождение входящего RST по хопам.
///
/// Сырые TTL сравнивать нельзя: сервер с init 64 и инжектор с init 128 дают
/// ложный «инжектор» по разнице TTL. Серверные хопы берутся из SYN-ACK:
/// совпадение TTL — `server`; ноль хопов — `local`; инжектор только если он
/// **ближе** к клиенту минимум на [`INJECTOR_HOPS_MARGIN`] хопов. Иначе
/// `unknown`, и один такой RST не даёт `InjectedReset`.
#[must_use]
pub fn classify_rst_origin(server_ttl: Option<u8>, rst_ttl: u8) -> RstOrigin {
    let Some(server_ttl) = server_ttl else {
        return RstOrigin::Unknown;
    };
    if rst_ttl == server_ttl {
        return RstOrigin::Server;
    }
    let Some(server_hops) = hops_from_ttl(server_ttl) else {
        return RstOrigin::Unknown;
    };
    let Some(injector_hops) = hops_from_ttl(rst_ttl) else {
        return RstOrigin::Unknown;
    };
    if injector_hops == 0 {
        return RstOrigin::Local;
    }
    if injector_hops.saturating_add(INJECTOR_HOPS_MARGIN) <= server_hops {
        RstOrigin::Injector
    } else {
        RstOrigin::Unknown
    }
}

/// Ограниченная таблица свидетельств соединений по 4-tuple.
#[derive(Debug)]
pub struct ConnTable {
    conns: HashMap<FlowKey, (RuleKey, Ipv4Addr, ConnEvidence)>,
    per_endpoint_capacity: usize,
    capacity: usize,
    ttl: Duration,
    late_events: u64,
}

impl Default for ConnTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnTable {
    /// Создаёт таблицу со значениями по умолчанию.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_CONNS_PER_ENDPOINT, DEFAULT_CONN_TTL)
    }

    /// Создаёт таблицу с явными границами.
    #[must_use]
    pub fn with_limits(per_endpoint_capacity: usize, ttl: Duration) -> Self {
        Self::with_global_limits(per_endpoint_capacity, DEFAULT_CONNS_CAPACITY, ttl)
    }

    /// Создаёт таблицу с явным глобальным пределом.
    #[must_use]
    pub fn with_global_limits(
        per_endpoint_capacity: usize,
        capacity: usize,
        ttl: Duration,
    ) -> Self {
        Self {
            conns: HashMap::new(),
            per_endpoint_capacity,
            capacity,
            ttl,
            late_events: 0,
        }
    }

    /// Открывает свидетельство потока; повторный Hello на том же 4-tuple
    /// начинает новое воплощение и не наследует старые счётчики.
    pub fn open(
        &mut self,
        flow: FlowKey,
        rule: RuleKey,
        ip: Ipv4Addr,
        strategy: StrategyId,
        src_port: u16,
        now: Duration,
    ) -> &mut ConnEvidence {
        self.prune(now);
        self.conns.remove(&flow);
        let count = self
            .conns
            .values()
            .filter(|(key, key_ip, _)| *key == rule && *key_ip == ip)
            .count();
        if count >= self.per_endpoint_capacity {
            let victim = self
                .conns
                .iter()
                .filter(|(_, (key, key_ip, _))| *key == rule && *key_ip == ip)
                .min_by_key(|(_, (_, _, evidence))| evidence.last_seen)
                .map(|(flow, _)| *flow);
            if let Some(flow) = victim {
                self.conns.remove(&flow);
            }
        }
        if self.conns.len() >= self.capacity {
            self.evict_globally();
        }
        let entry = self
            .conns
            .entry(flow)
            .or_insert_with(|| (rule, ip, ConnEvidence::new(strategy, src_port, now)));
        &mut entry.2
    }

    /// Возвращает свидетельство потока только для чтения.
    #[must_use]
    pub fn get(&self, flow: &FlowKey) -> Option<&ConnEvidence> {
        self.conns.get(flow).map(|(_, _, evidence)| evidence)
    }

    /// Возвращает endpoint и свидетельство потока без изменений.
    fn endpoint(&self, flow: &FlowKey) -> Option<(&RuleKey, Ipv4Addr, &ConnEvidence)> {
        self.conns
            .get(flow)
            .map(|(rule, ip, evidence)| (rule, *ip, evidence))
    }

    /// Возвращает свидетельство потока; позднее событие вытесненного/истёкшего
    /// потока не создаёт новый слот.
    pub fn get_mut(&mut self, flow: FlowKey) -> Option<&mut ConnEvidence> {
        self.conns.get_mut(&flow).map(|(_, _, evidence)| evidence)
    }

    /// Возвращает свидетельство для события и считает поздним событие
    /// классифицированного потока, которого уже нет.
    pub fn get_for_event(&mut self, flow: FlowKey, classified: bool) -> Option<&mut ConnEvidence> {
        self.entry_for_event(flow, classified)
            .map(|(_, _, evidence)| evidence)
    }

    /// Возвращает ключ endpoint и свидетельство потока без их создания.
    pub fn entry(&mut self, flow: FlowKey) -> Option<(&RuleKey, &Ipv4Addr, &mut ConnEvidence)> {
        let (rule, ip, evidence) = self.conns.get_mut(&flow)?;
        Some((rule, ip, evidence))
    }

    /// Как Self::get_for_event, но вместе с ключом endpoint.
    fn entry_for_event(
        &mut self,
        flow: FlowKey,
        classified: bool,
    ) -> Option<(&RuleKey, &Ipv4Addr, &mut ConnEvidence)> {
        if classified && !self.conns.contains_key(&flow) {
            self.late_events = self.late_events.saturating_add(1);
        }
        self.entry(flow)
    }

    /// Удаляет свидетельство потока; возвращает true, если слот был.
    pub fn remove(&mut self, flow: FlowKey) -> bool {
        self.conns.remove(&flow).is_some()
    }

    /// Удаляет свидетельства старше TTL.
    pub fn prune(&mut self, now: Duration) {
        let ttl = self.ttl;
        self.conns
            .retain(|_, (_, _, evidence)| now.saturating_sub(evidence.last_seen) < ttl);
    }

    /// Вытесняет самое старое свидетельство по last_seen.
    fn evict_globally(&mut self) {
        let victim = self
            .conns
            .iter()
            .min_by_key(|(_, (_, _, evidence))| evidence.last_seen)
            .map(|(flow, _)| *flow);
        if let Some(flow) = victim {
            self.conns.remove(&flow);
        }
    }

    /// Число потоков в таблице.
    #[must_use]
    pub fn len(&self) -> usize {
        self.conns.len()
    }

    /// Возвращает true, если таблица пуста.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    /// Число поздних событий (для `detect.late_event`).
    #[must_use]
    pub fn late_events(&self) -> u64 {
        self.late_events
    }
}

/// Максимум стратегий на один endpoint `(хост, IP)`.
pub const DEFAULT_STRATEGIES_PER_ENDPOINT: usize = 8;

/// Максимум endpoint'ов в таблице стратегий.
pub const DEFAULT_ENDPOINTS: usize = 4_096;

/// Полное состояние вердиктов одного процесса.
///
/// Объединяет таблицы потоков, SYN-попыток и SNI со свидетельствами стратегий
/// на endpoint. Методы событий обновляют свидетельства и возвращают вердикт
/// только при пересечении порога; уже выданный вердикт повторно не выдаётся.
#[derive(Debug)]
pub struct VerdictState {
    conns: ConnTable,
    /// Потоки, по которым был Hello: поздние события таких потоков считаются
    /// поздними и после вытеснения слота.
    recent_hellos: std::collections::HashMap<FlowKey, Duration>,

    attempts: AttemptTable,
    snis: SniTable,
    strategies: HashMap<EndpointId, HashMap<StrategyId, StrategyEvidence>>,
    endpoint_capacity: usize,
    strategy_capacity: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EndpointId(RuleKey, Ipv4Addr);

impl Hash for EndpointId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
        self.1.hash(state);
    }
}

trait EndpointKey {
    fn rule(&self) -> &RuleKey;
    fn ip(&self) -> Ipv4Addr;
}

impl EndpointKey for EndpointId {
    fn rule(&self) -> &RuleKey {
        &self.0
    }

    fn ip(&self) -> Ipv4Addr {
        self.1
    }
}

impl EndpointKey for (&RuleKey, Ipv4Addr) {
    fn rule(&self) -> &RuleKey {
        self.0
    }

    fn ip(&self) -> Ipv4Addr {
        self.1
    }
}

impl PartialEq for dyn EndpointKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.rule() == other.rule() && self.ip() == other.ip()
    }
}

impl Eq for dyn EndpointKey + '_ {}

impl Hash for dyn EndpointKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.rule().hash(state);
        self.ip().hash(state);
    }
}

impl<'a> Borrow<dyn EndpointKey + 'a> for EndpointId {
    fn borrow(&self) -> &(dyn EndpointKey + 'a) {
        self
    }
}

impl VerdictState {
    /// Создаёт состояние с лимитами по умолчанию.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_ENDPOINTS, DEFAULT_STRATEGIES_PER_ENDPOINT)
    }

    /// Создаёт состояние с явными лимитами endpoint'ов и стратегий.
    ///
    /// Ноль поднимается до одного: endpoint без слотов не имеет смысла.
    #[must_use]
    pub fn with_limits(endpoint_capacity: usize, strategy_capacity: usize) -> Self {
        Self {
            conns: ConnTable::new(),
            recent_hellos: HashMap::new(),
            attempts: AttemptTable::new(),
            snis: SniTable::new(),
            strategies: HashMap::new(),
            endpoint_capacity: endpoint_capacity.max(1),
            strategy_capacity: strategy_capacity.max(1),
        }
    }

    /// Учитывает SYN и сообщает, началось ли новое воплощение 4-tuple.
    ///
    /// Новый seq означает переиспользование 4-tuple: свидетельство потока
    /// удаляется, а попытка начинает счёт заново. Повтор SYN с тем же seq
    /// остаётся ретрансмиссией.
    pub fn on_syn(&mut self, flow: FlowKey, ip: Ipv4Addr, seq: u32, now: Duration) -> bool {
        let Some(attempt) = self.attempts.attempt_mut(flow, ip, now) else {
            return false;
        };
        let new_incarnation = attempt.syn_seq != Some(seq);
        attempt.observe_syn(seq, now);
        if new_incarnation {
            attempt.synack_at = None;
            attempt.connect_rst_at = None;
            attempt.synack_ttl = None;
            self.conns.remove(flow);
        }
        new_incarnation
    }

    /// Учитывает SYN-ACK и запоминает его TTL для классификации RST.
    pub fn on_synack(&mut self, flow: FlowKey, ip: Ipv4Addr, ttl: u8, now: Duration) {
        if let Some(attempt) = self.attempts.attempt_mut(flow, ip, now) {
            attempt.synack_at = Some(now);
            attempt.synack_ttl = Some(ttl);
        }
    }

    /// Открывает свидетельство потока на Hello.
    ///
    /// SYN-ACK берётся из таблицы попыток: поток, поднятый до старта службы,
    /// не получает `synack_seen` и не может дать TLS-вердикт. Для доменного
    /// правила хост регистрируется в [`SniTable`].
    pub fn on_hello(&mut self, flow: FlowKey, rule: RuleKey, strategy: StrategyId, now: Duration) {
        self.recent_hellos.insert(flow, now);
        if self.recent_hellos.len() > RECENT_HELLOS_CAPACITY {
            let victim = self
                .recent_hellos
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(flow, _)| *flow);
            if let Some(flow) = victim {
                self.recent_hellos.remove(&flow);
            }
        }
        let Some(ip) = ipv4_dst(flow) else {
            return;
        };
        let src_port = flow.src_port;
        let synack_seen = self
            .attempts
            .get(&flow)
            .is_some_and(TcpAttempt::is_established);
        let host = rule.as_domain().cloned();
        let evidence = self.conns.open(flow, rule, ip, strategy, src_port, now);
        evidence.synack_seen = synack_seen;
        evidence.last_seen = now;
        if let Some(host) = host {
            self.snis.note(ip, host, false, false, now);
        }
    }

    /// Отмечает ServerHello на потоке и у хоста.
    pub fn on_server_hello(&mut self, flow: FlowKey, now: Duration) {
        let Some((rule, ip, evidence)) = self.conns.entry_for_event(flow, true) else {
            return;
        };
        evidence.server_hello = true;
        evidence.last_seen = now;
        let ip = *ip;
        if let Some(host) = rule.as_domain().cloned() {
            self.snis.note(ip, host, true, false, now);
        }
    }

    /// Отмечает читаемый alert от сервера.
    pub fn on_server_alert(&mut self, flow: FlowKey, now: Duration) {
        if let Some(evidence) = self.conns.get_for_event(flow, true) {
            evidence.alert = true;
            evidence.last_seen = now;
        }
    }

    /// Учитывает клиентский fatal certificate alert.
    ///
    /// Возвращает [`Verdict::Intercepted`] в момент, когда на IP впервые
    /// набралось достаточно хостов с certificate failure. `Intercepted` —
    /// свойство IP и в endpoint стратегии не пишется.
    pub fn on_client_cert_alert(&mut self, flow: FlowKey, now: Duration) -> Option<Verdict> {
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, true)?;
        evidence.alert = true;
        evidence.last_seen = now;
        let ip = *ip;
        let host = rule.as_domain().cloned()?;
        let was_intercepted = self.snis.intercepted(ip, now);
        self.snis.note(ip, host, false, true, now);
        (!was_intercepted && self.snis.intercepted(ip, now)).then_some(Verdict::Intercepted)
    }

    /// Классифицирует входящий TCP RST по наблюдённому SYN-ACK TTL без
    /// изменения состояния вердиктов.
    #[must_use]
    pub fn peek_reset_origin(&self, flow: &FlowKey, rst_ttl: u8) -> RstOrigin {
        let server_ttl = self
            .attempts
            .get(flow)
            .and_then(|attempt| attempt.synack_ttl);
        classify_rst_origin(server_ttl, rst_ttl)
    }

    /// Учитывает входящий RST после ClientHello.
    ///
    /// Происхождение считается по TTL SYN-ACK и TTL RST: injector кормит
    /// `InjectedReset`, server/unknown кормят `TlsFailing`, local не кормит
    /// ничего. Поток без SYN-ACK в классификации не участвует.
    pub fn on_reset(&mut self, flow: FlowKey, rst_ttl: u8, now: Duration) -> Option<Verdict> {
        let server_ttl = self
            .attempts
            .get(&flow)
            .and_then(|attempt| attempt.synack_ttl);
        let origin = classify_rst_origin(server_ttl, rst_ttl);
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, true)?;
        evidence.rst_origin = Some(origin);
        evidence.last_seen = now;
        if !evidence.can_fail_tls() || evidence.verdict.is_some() {
            return None;
        }
        let port = evidence.src_port;
        let verdict = strategy_mut(
            &mut self.strategies,
            self.endpoint_capacity,
            self.strategy_capacity,
            rule,
            *ip,
            &evidence.strategy,
            now,
        )
        .note_rst(port, origin, now);
        if verdict.is_some() {
            evidence.verdict = verdict;
        }
        verdict
    }

    /// Учитывает серверные байты после hello.
    ///
    /// На пересечении порога фиксирует Healthy стратегии и IP. Горячий путь
    /// не клонирует ключ правила: копия нужна только при создании endpoint.
    pub fn on_app_bytes(&mut self, flow: FlowKey, bytes: usize, now: Duration) -> Option<Verdict> {
        self.on_app_bytes_seen(flow, bytes, now, true)
    }

    /// Учитывает серверные байты с явным признаком классификации.
    ///
    /// classified=false означает, что поток никогда не классифицировался
    /// (например, порт 80 без ClientHello): его байты не должны попадать в
    /// detect.late_event, который считает только вытесненные потоки.
    pub fn on_app_bytes_seen(
        &mut self,
        flow: FlowKey,
        bytes: usize,
        now: Duration,
        classified: bool,
    ) -> Option<Verdict> {
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, classified)?;
        let verdict = evidence.add_bytes(bytes, now)?;
        strategy_mut(
            &mut self.strategies,
            self.endpoint_capacity,
            self.strategy_capacity,
            rule,
            *ip,
            &evidence.strategy,
            now,
        )
        .record_healthy(now);
        self.snis.note_healthy(*ip, now);
        Some(verdict)
    }

    /// Учитывает клиентский app-data после ServerHello.
    ///
    /// Возвращает true только на первом переходе в `client_payload`.
    pub fn on_client_app_data(
        &mut self,
        flow: FlowKey,
        seq: u32,
        bytes: usize,
        now: Duration,
    ) -> ClientPayloadOutcome {
        let Some((rule, ip, evidence)) = self.conns.entry_for_event(flow, true) else {
            return ClientPayloadOutcome::default();
        };
        let was_payload = evidence.client_payload;
        let data = evidence.add_client_app_data(seq, bytes, now);
        let first_payload = evidence.client_payload && !was_payload;
        // Положительный stall: после настоящего payload клиент повторяет
        // сегмент, а сервер отдал меньше 32 КиБ. Так Throttled достижим и в
        // data-фазе, где handshake-таймаут уже не работает (pin снят).
        let stall = data.retransmit
            && evidence.client_stall_retransmits >= STALL_RETRANSMITS
            && evidence.client_payload
            && evidence.can_fail_tls()
            && evidence.bytes < HEALTHY_BYTES
            && evidence.verdict.is_none();
        let port = evidence.src_port;
        let verdict = if stall {
            let verdict = strategy_mut(
                &mut self.strategies,
                self.endpoint_capacity,
                self.strategy_capacity,
                rule,
                *ip,
                &evidence.strategy,
                now,
            )
            .record_failure(port, Verdict::Throttled, now);
            if verdict.is_some() {
                evidence.verdict = verdict;
            }
            verdict
        } else {
            None
        };
        ClientPayloadOutcome {
            first_payload,
            verdict,
        }
    }

    /// Возвращает true, если поток когда-то проходил Hello.
    ///
    /// Нужно, чтобы байты потока, чей слот уже вытеснен (или чей 4-tuple
    /// переиспользован), считались поздним событием, а порт 80 без Hello —
    /// никогда.
    #[must_use]
    pub fn is_recent_hello(&self, flow: &FlowKey, now: Duration) -> bool {
        self.recent_hellos
            .get(flow)
            .is_some_and(|at| now.saturating_sub(*at) < DEFAULT_CONN_TTL)
    }

    /// Возвращает true, если для потока есть свидетельство.
    ///
    /// Pipeline использует это вместо собственного зеркала: одно состояние —
    /// один владелец, и TTL совпадает.
    #[must_use]
    pub fn has_evidence(&self, flow: &FlowKey) -> bool {
        self.conns.get(flow).is_some()
    }

    /// Возвращает true, если по потоку больше не ожидается вердикт
    /// (вердикт уже защёлкнут или открытого свидетельства нет).
    #[must_use]
    pub fn is_verdict_closed(&self, flow: &FlowKey) -> bool {
        self.conns
            .get(flow)
            .is_none_or(|evidence| evidence.verdict.is_some())
    }

    /// Возвращает true, если поток уже получил ServerHello.
    #[must_use]
    pub fn has_server_hello(&self, flow: &FlowKey) -> bool {
        self.conns
            .get(flow)
            .is_some_and(|evidence| evidence.server_hello)
    }

    /// Возвращает происхождение последнего входящего RST потока.
    ///
    /// Нужно только для наблюдения detect.local_reset: вердикт по local-RST
    /// не выдаётся, но факт локальной инъекции должен быть виден.
    #[must_use]
    pub fn reset_origin(&self, flow: &FlowKey) -> Option<RstOrigin> {
        self.conns.get(flow)?.rst_origin
    }

    /// Учитывает FIN клиента после ServerHello.
    ///
    /// Clean close с payload и серверными байтами даёт Healthy. FIN до
    /// ServerHello — отмена проигравшей попытки: свидетельство удаляется без
    /// вердикта.
    pub fn on_fin(&mut self, flow: FlowKey, now: Duration) -> Option<Verdict> {
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, true)?;
        evidence.last_seen = now;
        if !evidence.server_hello {
            self.conns.remove(flow);
            return None;
        }
        let verdict = evidence.close_by_fin(now)?;
        strategy_mut(
            &mut self.strategies,
            self.endpoint_capacity,
            self.strategy_capacity,
            rule,
            *ip,
            &evidence.strategy,
            now,
        )
        .record_healthy(now);
        self.snis.note_healthy(*ip, now);
        Some(verdict)
    }

    /// При смене сети сохраняет накопленные оценки стратегий и SNI.
    pub(crate) fn cancel_pending_observations(&mut self) {
        self.conns.conns.clear();
        self.attempts.clear();
        self.recent_hellos.clear();
    }

    /// Удаляет свидетельство потока по клиентскому abort или RST.
    pub fn on_abort(&mut self, flow: FlowKey) {
        self.conns.remove(flow);
    }

    /// Учитывает timeout потока.
    ///
    /// Без ServerHello это `TlsFailing`, после payload при малых байтах —
    /// `Throttled`. Поток без SYN-ACK в вердикте не участвует.
    pub fn on_timeout(&mut self, flow: FlowKey, now: Duration) -> Option<Verdict> {
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, true)?;
        evidence.last_seen = now;
        if !evidence.can_fail_tls() || evidence.verdict.is_some() {
            return None;
        }
        let kind = if evidence.server_hello {
            if evidence.client_payload && evidence.bytes < HEALTHY_BYTES {
                Verdict::Throttled
            } else {
                return None;
            }
        } else {
            Verdict::TlsFailing
        };
        let port = evidence.src_port;
        let verdict = strategy_mut(
            &mut self.strategies,
            self.endpoint_capacity,
            self.strategy_capacity,
            rule,
            *ip,
            &evidence.strategy,
            now,
        )
        .record_failure(port, kind, now);
        if verdict.is_some() {
            evidence.verdict = verdict;
        }
        verdict
    }

    /// Учитывает исчерпание ретрансмиссий после payload.
    pub fn on_retransmit(&mut self, flow: FlowKey, now: Duration) -> Option<Verdict> {
        let (rule, ip, evidence) = self.conns.entry_for_event(flow, true)?;
        evidence.last_seen = now;
        // Поток без SYN-ACK не даёт Throttled: его исход только в detect.*.
        if evidence.verdict.is_some()
            || !evidence.can_fail_tls()
            || !evidence.client_payload
            || evidence.bytes >= HEALTHY_BYTES
        {
            return None;
        }
        let port = evidence.src_port;
        let verdict = strategy_mut(
            &mut self.strategies,
            self.endpoint_capacity,
            self.strategy_capacity,
            rule,
            *ip,
            &evidence.strategy,
            now,
        )
        .record_failure(port, Verdict::Throttled, now);
        if verdict.is_some() {
            evidence.verdict = verdict;
        }
        verdict
    }

    /// Возвращает true, если доля отказов SYN по адресу высока.
    #[must_use]
    pub fn tcp_failing(&self, ip: Ipv4Addr, now: Duration) -> bool {
        // Индекс по IP делает вызов дешёвым без кэша: time-based blackhole
        // становится true без нового пакета, и любой кэш false его бы скрыл.
        self.attempts.tcp_failing(ip, now)
    }

    /// Возвращает true, если адрес перехвачен (≥4 хоста с certificate alert).
    #[must_use]
    pub fn intercepted(&self, ip: Ipv4Addr, now: Duration) -> bool {
        self.snis.intercepted(ip, now)
    }

    /// Число поздних событий истёкших или вытесненных потоков.
    #[must_use]
    pub fn late_events(&self) -> u64 {
        self.conns.late_events()
    }

    /// Удаляет истёкшие свидетельства всех таблиц.
    pub fn prune(&mut self, now: Duration) {
        self.conns.prune(now);
        self.attempts.prune(now);
        self.snis.prune(now);
        self.recent_hellos
            .retain(|_, at| now.saturating_sub(*at) < DEFAULT_CONN_TTL);

        let window = DEFAULT_VERDICT_WINDOW;
        self.strategies.retain(|_, endpoint| {
            endpoint.retain(|_, evidence| {
                evidence.is_banned(now) || now.saturating_sub(evidence.last_seen) < window
            });
            !endpoint.is_empty()
        });
    }

    /// Возвращает true, если стратегия забанена на endpoint.
    #[must_use]
    pub fn is_banned(
        &self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        now: Duration,
    ) -> bool {
        let lookup: &dyn EndpointKey = &(rule, ip);
        self.strategies
            .get(lookup)
            .and_then(|endpoint| endpoint.get(strategy))
            .is_some_and(|evidence| evidence.is_banned(now))
    }

    /// Возвращает ключ правила для отслеживаемого потока, если он известен.
    #[must_use]
    pub fn rule_for(&self, flow: &FlowKey) -> Option<RuleKey> {
        self.conns.endpoint(flow).map(|(rule, _, _)| rule.clone())
    }

    /// Возвращает идентичность защёлкнутого негативного вердикта потока.
    ///
    /// Проверяются оба источника latch: вердикт самого ConnEvidence и вердикт
    /// стратегии на endpoint. Правило и адрес берутся из записи соединения,
    /// поэтому уведомление всегда адресовано тому домену, который действительно
    /// наблюдал поток. Healthy и отсутствие вердикта дают None.
    #[must_use]
    pub fn ban_for(&self, flow: &FlowKey) -> Option<VerdictBan> {
        let (rule, ip, evidence) = self.conns.endpoint(flow)?;
        let conn_negative = evidence
            .verdict
            .is_some_and(|verdict| verdict.is_negative());
        let lookup: &dyn EndpointKey = &(rule, ip);
        let strategy_negative = self
            .strategies
            .get(lookup)
            .and_then(|endpoint| endpoint.get(&evidence.strategy))
            .and_then(|strategy| strategy.verdict)
            .is_some_and(|(verdict, _)| verdict.is_negative());
        (conn_negative || strategy_negative).then(|| VerdictBan {
            rule: rule.clone(),
            ip,
            strategy: evidence.strategy.clone(),
        })
    }
}

impl Default for VerdictState {
    fn default() -> Self {
        Self::new()
    }
}

/// Переводит адрес назначения потока в IPv4; IPv6 не даёт свидетельств.
fn ipv4_dst(flow: FlowKey) -> Option<Ipv4Addr> {
    match flow.dst_ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Возвращает свидетельство стратегии, создавая endpoint и стратегию с
/// вытеснением старейших по `last_seen`.
fn strategy_mut<'a>(
    strategies: &'a mut HashMap<EndpointId, HashMap<StrategyId, StrategyEvidence>>,
    endpoint_capacity: usize,
    strategy_capacity: usize,
    rule: &RuleKey,
    ip: Ipv4Addr,
    strategy: &StrategyId,
    now: Duration,
) -> &'a mut StrategyEvidence {
    let lookup: &dyn EndpointKey = &(rule, ip);
    if !strategies.contains_key(lookup) {
        if strategies.len() >= endpoint_capacity {
            evict_endpoint(strategies);
        }
        strategies.insert(EndpointId(rule.clone(), ip), HashMap::new());
    }
    let endpoint = strategies
        .get_mut(lookup)
        .expect("endpoint exists after insert");
    strategy_in_endpoint(endpoint, strategy_capacity, strategy, now)
}

/// Возвращает стратегию endpoint'а, вытесняя старейшую по `last_seen`.
fn strategy_in_endpoint<'a>(
    endpoint: &'a mut HashMap<StrategyId, StrategyEvidence>,
    capacity: usize,
    strategy: &StrategyId,
    now: Duration,
) -> &'a mut StrategyEvidence {
    if !endpoint.contains_key(strategy) {
        if endpoint.len() >= capacity {
            let victim = endpoint
                .iter()
                .min_by_key(|(_, evidence)| evidence.last_seen)
                .map(|(id, _)| id.clone());
            if let Some(id) = victim {
                endpoint.remove(&id);
            }
        }
        endpoint.insert(strategy.clone(), StrategyEvidence::default());
    }
    let evidence = endpoint
        .get_mut(strategy)
        .expect("strategy exists after insert");
    evidence.last_seen = evidence.last_seen.max(now);
    evidence
}

/// Вытесняет endpoint со старейшим максимальным `last_seen`.
fn evict_endpoint(strategies: &mut HashMap<EndpointId, HashMap<StrategyId, StrategyEvidence>>) {
    let victim = strategies
        .iter()
        .map(|(key, endpoint)| {
            let last_seen = endpoint
                .values()
                .map(|evidence| evidence.last_seen)
                .max()
                .unwrap_or_default();
            (key, last_seen)
        })
        .min_by_key(|(_, last_seen)| *last_seen)
        .map(|(key, _)| key.clone());
    if let Some(key) = victim {
        strategies.remove(&key);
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
    fn network_change_releases_the_per_ip_attempt_limit() {
        let mut state = VerdictState::new();
        state.attempts = AttemptTable::with_limits(64, 2, DEFAULT_ATTEMPT_TTL);
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        let now = Duration::ZERO;
        state.on_syn(flow(40_100), ip, 1, now);
        state.on_syn(flow(40_101), ip, 2, now);

        state.cancel_pending_observations();
        state.on_syn(flow(40_102), ip, 3, now);
        state.on_syn(flow(40_103), ip, 4, now);

        assert!(state.attempts.get(&flow(40_102)).is_some());
        assert!(state.attempts.get(&flow(40_103)).is_some());
        assert_eq!(state.attempts.len(), 2);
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
    fn intercepted_is_client_certificate_alerts_only() {
        // 4 pre-hello injector-RST — штатная SNI-блокировка, не перехват.
        // RST-ширина остаётся наблюдением, в Intercepted не входит.
        let mut pre_hello = SniTable::new();
        let ip = Ipv4Addr::new(198, 51, 100, 23);
        for index in 0..4 {
            pre_hello.note(
                ip,
                host(&format!("h{index}.example")),
                false,
                false,
                Duration::ZERO,
            );
        }
        assert!(!pre_hello.intercepted(ip, Duration::from_secs(1)));

        // MITM: ServerHello + клиентский fatal certificate alert ×4.
        let mut forged = SniTable::new();
        let forged_ip = Ipv4Addr::new(198, 51, 100, 24);
        for index in 0..4 {
            forged.note(
                forged_ip,
                host(&format!("c{index}.example")),
                true,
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
                true,
                true,
                Duration::ZERO,
            );
        }
        table.note_healthy(ip, Duration::from_secs(1));
        assert!(!table.intercepted(ip, Duration::from_secs(2)));
        let later = DEFAULT_VERDICT_WINDOW + Duration::from_secs(1);
        for index in 0..4 {
            table.note(ip, host(&format!("g{index}.example")), true, true, later);
        }
        assert!(table.intercepted(ip, later + Duration::from_secs(1)));
    }

    #[test]
    fn rst_origin_compares_hops_not_raw_ttl() {
        // Сервер Linux init 64 (47 -> 17 хопов), инжектор init 128 (120 -> 8).
        assert_eq!(classify_rst_origin(Some(47), 120), RstOrigin::Injector);
        // Сервер init 128 (110 -> 18), инжектор init 64 (55 -> 9).
        assert_eq!(classify_rst_origin(Some(110), 55), RstOrigin::Injector);
        // Разные семейства (59 -> init 64, 120 -> init 128): RST дальше
        // сервера, это не инжектор.
        assert_eq!(classify_rst_origin(Some(59), 120), RstOrigin::Unknown);
        assert_eq!(classify_rst_origin(Some(59), 59), RstOrigin::Server);
        // Ровно начальный TTL — локальная инъекция, не инжектор на дистанции.
        assert_eq!(classify_rst_origin(Some(59), 64), RstOrigin::Local);
        assert_eq!(classify_rst_origin(None, 64), RstOrigin::Unknown);
        assert_eq!(hops_from_ttl(47), Some(17));
        assert_eq!(hops_from_ttl(120), Some(8));
    }

    #[test]
    fn injected_reset_needs_two_confident_origins() {
        let mut ev = StrategyEvidence::default();
        assert_eq!(
            ev.note_rst(40_000, RstOrigin::Injector, Duration::ZERO),
            None
        );
        assert_eq!(
            ev.note_rst(40_001, RstOrigin::Unknown, Duration::from_secs(1)),
            None
        );
        assert_eq!(
            ev.note_rst(40_002, RstOrigin::Injector, Duration::from_secs(2)),
            Some(Verdict::InjectedReset)
        );
    }

    #[test]
    fn interception_window_starts_at_the_first_sni_observation() {
        let mut table = SniTable::default();
        let ip = Ipv4Addr::new(198, 51, 100, 30);
        let last_inside = Duration::from_secs(599);
        for domain in ["a.example", "b.example", "c.example", "d.example"] {
            table.note(ip, host(domain), true, false, Duration::ZERO);
            table.note(ip, host(domain), false, true, last_inside);
        }
        assert!(table.intercepted(ip, last_inside));
        assert!(!table.intercepted(ip, DEFAULT_VERDICT_WINDOW));
        let now = Duration::from_secs(601);
        table.prune(now);
        assert!(!table.intercepted(ip, now));
        assert_eq!(table.total, 0);
    }

    #[test]
    fn default_tables_use_standard_limits() {
        let attempts = AttemptTable::default();
        assert_eq!(attempts.capacity, DEFAULT_ATTEMPTS_CAPACITY);
        assert_eq!(attempts.per_ip_capacity, DEFAULT_ATTEMPTS_PER_IP);
        assert_eq!(attempts.ttl, DEFAULT_ATTEMPT_TTL);

        let sni = SniTable::default();
        assert_eq!(sni.capacity, DEFAULT_SNI_CAPACITY);
        assert_eq!(sni.per_ip_capacity, DEFAULT_SNI_PER_IP);

        let conns = ConnTable::default();
        assert_eq!(conns.capacity, DEFAULT_CONNS_CAPACITY);
        assert_eq!(conns.per_endpoint_capacity, DEFAULT_CONNS_PER_ENDPOINT);
        assert_eq!(conns.ttl, DEFAULT_CONN_TTL);
    }

    #[test]
    fn local_connection_eviction_makes_room_at_the_global_limit() {
        let mut table = ConnTable::with_global_limits(1, 2, DEFAULT_CONN_TTL);
        let ip = Ipv4Addr::new(198, 51, 100, 30);
        for (index, domain) in ["a.example", "b.example", "b.example"]
            .into_iter()
            .enumerate()
        {
            let port = 40_200 + index as u16;
            table.open(
                flow(port),
                crate::rules::RuleKey::domain(host(domain)),
                ip,
                strategy("tls_split"),
                port,
                Duration::from_secs(index as u64),
            );
        }
        assert_eq!(table.len(), 2);
        assert!(table.get(&flow(40_200)).is_some());
        assert!(table.get(&flow(40_201)).is_none());
        assert!(table.get(&flow(40_202)).is_some());
    }

    #[test]
    fn conn_table_evicts_the_oldest_last_seen_per_endpoint() {
        let mut table = ConnTable::with_limits(2, Duration::from_secs(600));
        let rule = crate::rules::RuleKey::domain(host("x.com"));
        let ip = Ipv4Addr::new(198, 51, 100, 30);
        for index in 0..3u16 {
            table.open(
                flow(40_200 + index),
                rule.clone(),
                ip,
                strategy("tls_split"),
                40_200 + index,
                Duration::from_secs(u64::from(index)),
            );
        }
        assert_eq!(table.len(), 2);
        assert!(table.get_mut(flow(40_200)).is_none());
        assert!(table.get_mut(flow(40_202)).is_some());
    }

    #[test]
    fn a_reused_four_tuple_starts_a_fresh_conn_evidence() {
        let mut table = ConnTable::new();
        let rule = crate::rules::RuleKey::domain(host("x.com"));
        let ip = Ipv4Addr::new(198, 51, 100, 31);
        table
            .open(
                flow(40_210),
                rule.clone(),
                ip,
                strategy("tls_split"),
                40_210,
                Duration::ZERO,
            )
            .bytes = 100;
        let fresh = table.open(
            flow(40_210),
            rule,
            ip,
            strategy("tls_fake_sni"),
            40_210,
            Duration::from_secs(1),
        );
        assert_eq!(fresh.strategy, strategy("tls_fake_sni"));
        assert_eq!(fresh.bytes, 0, "old incarnation is not inherited");
    }

    #[test]
    fn a_late_event_after_retention_is_counted_and_creates_no_slot() {
        let mut table = ConnTable::with_limits(8, Duration::from_secs(600));
        let rule = crate::rules::RuleKey::domain(host("x.com"));
        let ip = Ipv4Addr::new(198, 51, 100, 32);
        table.open(
            flow(40_220),
            rule,
            ip,
            strategy("tls_split"),
            40_220,
            Duration::ZERO,
        );
        table.prune(Duration::from_secs(601));
        assert!(table.get_for_event(flow(40_220), true).is_none());
        assert_eq!(table.late_events(), 1);
        assert!(table.get_mut(flow(40_220)).is_none());
    }
    #[test]
    fn client_upload_does_not_make_a_stalled_download_healthy() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_300, Duration::ZERO);
        conn.synack_seen = true;
        conn.server_hello = true;
        conn.client_payload = true;
        // 40 КиБ ушли от клиента, но сервер отдал только 2 КиБ.
        assert_eq!(conn.add_bytes(2 * 1024, Duration::from_secs(1)), None);
        assert_eq!(conn.verdict, None);
    }

    #[test]
    fn a_fin_before_server_hello_is_not_a_close() {
        let mut conn = ConnEvidence::new(strategy("tls_split"), 40_301, Duration::ZERO);
        conn.synack_seen = true;
        conn.client_payload = true;
        assert_eq!(conn.close_by_fin(Duration::from_secs(1)), None);
    }

    #[test]
    fn a_flow_without_synack_cannot_produce_tls_failures() {
        let conn = ConnEvidence::new(strategy("tls_split"), 40_302, Duration::ZERO);
        assert!(!conn.can_fail_tls());
    }
    #[test]
    fn an_unknown_post_hello_reset_feeds_tls_failing() {
        // Сервер в 3 хопах, RST в 1: разница меньше margin 5 -> unknown.
        let server_ttl = 61;
        let rst_ttl = 63;
        assert_eq!(
            classify_rst_origin(Some(server_ttl), rst_ttl),
            RstOrigin::Unknown
        );
        let mut ev = StrategyEvidence::default();
        assert_eq!(
            ev.note_rst(40_400, RstOrigin::Unknown, Duration::ZERO),
            None
        );
        assert_eq!(
            ev.note_rst(40_401, RstOrigin::Unknown, Duration::from_secs(1)),
            Some(Verdict::TlsFailing)
        );
        assert_eq!(ev.ban_reason, Some(Verdict::TlsFailing));
    }

    #[test]
    fn a_single_finished_record_is_not_client_payload() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_410, Duration::ZERO);
        // TLS 1.3: 60 байт Finished — один record, это не запрос.
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        assert!(!conn.client_payload);
        // 700 байт запроса хватает само по себе.
        conn.add_client_app_data(1_060, 700, Duration::from_secs(2));
        assert!(conn.client_payload);
    }

    #[test]
    fn a_retransmitted_finished_record_is_not_a_second_record() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_412, Duration::ZERO);
        // Один и тот же 60-байтный Finished пришёл трижды (ретрансмиссия).
        conn.add_client_app_data(2_000, 60, Duration::from_secs(1));
        let duplicate = conn.add_client_app_data(2_000, 60, Duration::from_secs(2));
        assert!(duplicate.retransmit, "the same segment is a retransmit");
        conn.add_client_app_data(2_000, 60, Duration::from_secs(3));
        assert!(!conn.client_payload, "duplicate Finished stays a handshake");
        assert_eq!(conn.client_app_records, 1);
    }

    #[test]
    fn an_overlapping_retransmission_is_not_a_second_record() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_413, Duration::ZERO);
        // Finished 1000..1060, затем пересобранный сегмент 1030..1090.
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        let overlap = conn.add_client_app_data(1_030, 60, Duration::from_secs(2));
        assert!(!overlap.retransmit, "the tail beyond the window is new");
        assert_eq!(
            conn.client_app_records, 1,
            "an overlapping retransmission is not a second record"
        );
        assert_eq!(conn.client_app_bytes, 90);
        assert!(!conn.client_payload);
    }

    #[test]
    fn one_client_retransmission_is_not_a_throttle() {
        let mut state = VerdictState::new();
        let r = rule("loss.example");
        for port in [41_600u16, 41_601] {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
            assert!(
                state
                    .on_client_app_data(f, 30_000, 700, Duration::from_millis(1))
                    .first_payload
            );
            assert_eq!(state.on_app_bytes(f, 1024, Duration::from_millis(2)), None);
            // Один повтор — обычная потеря на пути, не троттлинг.
            let once = state.on_client_app_data(f, 30_000, 700, Duration::from_millis(3));
            assert_eq!(once.verdict, None);
        }
        assert!(state.strategies.is_empty());
    }

    #[test]
    fn two_client_retransmissions_throttle_the_strategy() {
        let mut state = VerdictState::new();
        let r = rule("stall.example");
        let mut last = None;
        for (index, port) in [41_610u16, 41_611].into_iter().enumerate() {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
            state.on_client_app_data(f, 30_000, 700, Duration::from_millis(1));
            assert_eq!(state.on_app_bytes(f, 1024, Duration::from_millis(2)), None);
            assert_eq!(
                state
                    .on_client_app_data(f, 30_000, 700, Duration::from_millis(3))
                    .verdict,
                None
            );
            last = state
                .on_client_app_data(f, 30_000, 700, Duration::from_millis(4))
                .verdict;
            if index == 0 {
                assert_eq!(last, None);
            }
        }
        assert_eq!(last, Some(Verdict::Throttled));
    }
    #[test]
    fn an_out_of_order_head_is_new_data_not_a_retransmit() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_415, Duration::ZERO);
        // Хвост записи пришёл первым, затем её начало.
        conn.add_client_app_data(1_000, 300, Duration::from_secs(1));
        let head = conn.add_client_app_data(600, 400, Duration::from_secs(2));
        assert!(!head.retransmit, "the head is new data, not a repeat");
        assert_eq!(conn.client_app_bytes, 700);
        assert_eq!(conn.client_app_records, 2);
    }

    #[test]
    fn an_out_of_order_small_request_still_counts_as_payload() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_416, Duration::ZERO);
        // 120-байтный h2-запрос разрезан на две половины, хвост пришёл первым.
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        assert!(!conn.client_payload);
        conn.add_client_app_data(940, 60, Duration::from_secs(2));
        assert!(conn.client_payload, "the second record is the head");
        assert_eq!(conn.client_app_records, 2);
    }

    #[test]
    fn a_stall_counter_expires_between_retransmit_bursts() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_417, Duration::ZERO);
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        conn.add_client_app_data(1_000, 60, Duration::from_secs(2));
        assert_eq!(conn.client_stall_retransmits, 1);
        // Повтор через окно начинает счёт заново.
        conn.add_client_app_data(1_000, 60, Duration::from_secs(15));
        assert_eq!(conn.client_stall_retransmits, 1);
    }
    #[test]
    fn a_head_that_ends_inside_the_window_adds_only_the_head_bytes() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_418, Duration::ZERO);
        // Окно [1000, 1060), затем голова 940..1030 (60 новых байт до 1000).
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        conn.add_client_app_data(940, 90, Duration::from_secs(2));
        assert_eq!(conn.client_app_bytes, 120, "60 head bytes plus the 60 tail");
        assert_eq!(conn.client_app_records, 2);
        // Второй record уже payload.
        assert!(conn.client_payload);
    }

    #[test]
    fn a_sequence_wraparound_stays_contiguous() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_419, Duration::ZERO);
        let start = u32::MAX - 30;
        conn.add_client_app_data(start, 60, Duration::from_secs(1));
        // Конец первой записи перешёл через ноль: 29.
        conn.add_client_app_data(29, 60, Duration::from_secs(2));
        assert_eq!(conn.client_app_records, 2);
        assert_eq!(conn.client_app_bytes, 120);
    }
    #[test]
    fn tcp_failing_needs_four_attempts_and_half_the_share() {
        let ip = Ipv4Addr::new(198, 51, 100, 50);
        let mut three = AttemptTable::new();
        for port in 0..3u16 {
            let attempt = three
                .attempt_mut(flow(43_000 + port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(30 + u32::from(port), Duration::ZERO);
            attempt.connect_rst_at = Some(Duration::from_millis(1));
        }
        // Три отказа: попыток мало для вердикта.
        assert!(!three.tcp_failing(ip, Duration::from_secs(1)));

        // Четыре попытки, один отказ из четырёх: доля ниже половины.
        let mut low = AttemptTable::new();
        for (port, refused) in [
            (43_100u16, true),
            (43_101, false),
            (43_102, false),
            (43_103, false),
        ] {
            let attempt = low
                .attempt_mut(flow(port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(u32::from(port), Duration::ZERO);
            if refused {
                attempt.connect_rst_at = Some(Duration::from_millis(1));
            } else {
                attempt.synack_at = Some(Duration::from_millis(1));
            }
        }
        assert!(!low.tcp_failing(ip, Duration::from_secs(1)));

        // Ровно половина отказов при четырёх попытках — вердикт.
        let mut half = AttemptTable::new();
        for (port, refused) in [
            (43_200u16, true),
            (43_201, true),
            (43_202, false),
            (43_203, false),
        ] {
            let attempt = half
                .attempt_mut(flow(port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(u32::from(port), Duration::ZERO);
            if refused {
                attempt.connect_rst_at = Some(Duration::from_millis(1));
            } else {
                attempt.synack_at = Some(Duration::from_millis(1));
            }
        }
        assert!(half.tcp_failing(ip, Duration::from_secs(1)));
    }

    #[test]
    fn blackhole_needs_three_syns_or_twelve_seconds() {
        let ip = Ipv4Addr::new(198, 51, 100, 51);
        let mut table = AttemptTable::new();
        let attempt = table
            .attempt_mut(flow(43_200), ip, Duration::ZERO)
            .expect("attempt");
        attempt.observe_syn(7, Duration::ZERO);
        attempt.observe_syn(7, Duration::from_secs(1));
        assert!(!attempt.is_blackhole(Duration::from_secs(2)));
        attempt.observe_syn(7, Duration::from_secs(2));
        assert!(attempt.is_blackhole(Duration::from_secs(2)));
        // Один SYN, но прошло 12 секунд без SYN-ACK.
        let mut slow = TcpAttempt::default();
        slow.observe_syn(8, Duration::ZERO);
        assert!(!slow.is_blackhole(Duration::from_secs(11)));
        assert!(slow.is_blackhole(Duration::from_secs(12)));
    }
    #[test]
    fn tcp_failing_sees_a_time_based_blackhole_without_a_new_syn() {
        let ip = Ipv4Addr::new(198, 51, 100, 52);
        let mut table = AttemptTable::new();
        for port in 0..4u16 {
            let attempt = table
                .attempt_mut(flow(43_300 + port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(u32::from(port), Duration::ZERO);
        }
        // Молодые попытки без SYN-ACK — ещё не blackhole.
        assert!(!table.tcp_failing(ip, Duration::from_secs(1)));
        // Через 12 секунд попытки становятся blackhole без нового пакета:
        // это видно без кэша.
        assert!(table.tcp_failing(ip, Duration::from_secs(13)));
    }

    #[test]
    fn the_attempt_index_keeps_addresses_apart() {
        let a = Ipv4Addr::new(198, 51, 100, 53);
        let b = Ipv4Addr::new(198, 51, 100, 54);
        let mut table = AttemptTable::new();
        for port in 0..4u16 {
            let attempt = table
                .attempt_mut(flow(43_400 + port), a, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(u32::from(port), Duration::ZERO);
            attempt.connect_rst_at = Some(Duration::from_millis(1));
        }
        assert!(table.tcp_failing(a, Duration::from_secs(1)));
        assert!(!table.tcp_failing(b, Duration::from_secs(1)));
        table.prune(Duration::from_secs(1));
        assert!(table.tcp_failing(a, Duration::from_secs(1)));
        assert!(!table.tcp_failing(b, Duration::from_secs(1)));
    }
    #[test]
    fn a_sequence_gap_does_not_invent_bytes() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_414, Duration::ZERO);
        conn.add_client_app_data(1_000, 60, Duration::from_secs(1));
        // Разрыв в 4 КиБ: учитываются только реально наблюдённые 60 байт.
        conn.add_client_app_data(5_000, 60, Duration::from_secs(2));
        assert_eq!(conn.client_app_bytes, 120);
        assert_eq!(conn.client_app_records, 2);
        // Второй отдельный record уже считается payload, но байтов — 120.
        assert!(conn.client_payload);
    }
    #[test]
    fn a_second_small_app_record_counts_as_client_payload() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 40_411, Duration::ZERO);
        // h2 с сжатыми HPACK-заголовками: 120 байт, но второй record.
        conn.add_client_app_data(3_000, 120, Duration::from_secs(1));
        assert!(!conn.client_payload);
        conn.add_client_app_data(3_120, 120, Duration::from_secs(2));
        assert!(conn.client_payload);
    }
    #[test]
    fn a_retransmit_without_synack_cannot_throttle() {
        let mut state = VerdictState::new();
        let f = flow(42_000);
        let r = rule("no-synack.example");
        // Служба стартовала при живом соединении: SYN-ACK не наблюдался.
        state.on_hello(f, r, strategy("tls_split"), Duration::ZERO);
        state.on_server_hello(f, Duration::from_millis(1));
        // Payload виден и без SYN-ACK, но вердикта из него не построить.
        let payload = state.on_client_app_data(f, 10_000, 700, Duration::from_millis(2));
        assert!(payload.first_payload);
        // Ретрансмиссия того же сегмента тоже не даёт Throttled без SYN-ACK.
        let retransmit = state.on_client_app_data(f, 10_000, 700, Duration::from_millis(3));
        assert_eq!(retransmit.verdict, None);
        assert_eq!(state.on_retransmit(f, Duration::from_millis(4)), None);
        assert!(state.strategies.is_empty());
    }

    #[test]
    fn thirty_two_kib_stays_healthy_even_after_a_server_alert() {
        let mut conn = ConnEvidence::new(strategy("tls_fake_sni"), 42_010, Duration::ZERO);
        conn.synack_seen = true;
        conn.server_hello = true;
        conn.alert = true;
        assert_eq!(
            conn.add_bytes(40 * 1024, Duration::from_secs(1)),
            Some(Verdict::Healthy)
        );
    }

    #[test]
    fn completed_attempts_are_evicted_before_open_ones() {
        let mut table = AttemptTable::with_limits(4, 100, DEFAULT_ATTEMPT_TTL);
        let ip = Ipv4Addr::new(198, 51, 100, 40);
        // Две завершённые попытки и две открытые; новая вытесняет завершённую.
        for (port, established) in [
            (42_100u16, true),
            (42_101, true),
            (42_102, false),
            (42_103, false),
        ] {
            let attempt = table
                .attempt_mut(flow(port), ip, Duration::ZERO)
                .expect("attempt");
            attempt.observe_syn(1, Duration::ZERO);
            if established {
                attempt.synack_at = Some(Duration::from_millis(1));
            }
        }
        let _ = table
            .attempt_mut(flow(42_104), ip, Duration::from_millis(2))
            .expect("attempt");
        let open_survived = [42_102u16, 42_103]
            .into_iter()
            .filter(|port| table.get(&flow(*port)).is_some())
            .count();
        assert_eq!(open_survived, 2, "in-flight attempts must survive eviction");
    }

    #[test]
    fn the_connection_table_has_a_global_capacity() {
        let mut table = ConnTable::with_global_limits(8, 3, DEFAULT_CONN_TTL);
        for port in 42_200u16..42_205 {
            table.open(
                flow(port),
                rule("cap.example"),
                server_ip(),
                strategy("tls_split"),
                port,
                Duration::from_millis(u64::from(port - 42_199)),
            );
        }
        assert!(table.len() <= 3, "global capacity must bound the table");
        assert!(table.get(&flow(42_204)).is_some(), "newest survives");
    }

    #[test]
    fn the_sni_table_has_a_global_capacity() {
        let mut table = SniTable::with_limit(8);
        table.capacity = 3;
        for index in 0..5u8 {
            table.note(
                Ipv4Addr::new(203, 0, 113, index),
                host("cap.example"),
                true,
                true,
                Duration::from_millis(u64::from(index)),
            );
        }
        table.prune(Duration::from_millis(6));
        assert!(table.total <= 3, "global capacity must bound the SNI table");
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

    fn server_ip() -> Ipv4Addr {
        Ipv4Addr::new(198, 51, 100, 20)
    }

    fn rule(name: &str) -> RuleKey {
        RuleKey::Domain(host(name))
    }

    fn open_flow(
        state: &mut VerdictState,
        flow: FlowKey,
        rule: &RuleKey,
        name: &str,
        ttl: u8,
        now: Duration,
    ) {
        state.on_syn(flow, server_ip(), 100, now);
        state.on_synack(flow, server_ip(), ttl, now);
        state.on_hello(flow, rule.clone(), strategy(name), now);
        state.on_server_hello(flow, now);
    }

    #[test]
    fn a_tls13_preconnect_fin_is_neither_healthy_nor_throttled() {
        let mut state = VerdictState::new();
        let f = flow(41_000);
        let r = rule("preconnect.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        let finished = state.on_client_app_data(f, 10_000, 60, Duration::from_millis(1));
        assert!(!finished.first_payload);
        assert_eq!(finished.verdict, None);
        assert_eq!(state.on_fin(f, Duration::from_millis(2)), None);
        let (_, _, evidence) = state.conns.entry(f).expect("evidence");
        assert!(!evidence.client_payload);
        assert_eq!(evidence.verdict, None);
        assert!(state.strategies.is_empty());
    }

    #[test]
    fn a_tls13_request_with_40k_server_bytes_is_healthy() {
        let mut state = VerdictState::new();
        let f = flow(41_010);
        let r = rule("request.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        assert!(
            state
                .on_client_app_data(f, 10_000, 700, Duration::from_millis(1))
                .first_payload
        );
        assert_eq!(
            state.on_app_bytes(f, 40 * 1024, Duration::from_millis(2)),
            Some(Verdict::Healthy)
        );
    }

    #[test]
    fn a_second_small_h2_record_is_client_payload() {
        let mut state = VerdictState::new();
        let f = flow(41_020);
        let r = rule("h2.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        assert!(
            !state
                .on_client_app_data(f, 20_000, 120, Duration::from_millis(1))
                .first_payload
        );
        assert!(
            state
                .on_client_app_data(f, 20_120, 120, Duration::from_millis(2))
                .first_payload
        );
    }

    #[test]
    fn an_unknown_post_hello_rst_is_tls_failing_not_injected_reset() {
        let mut state = VerdictState::new();
        let r = rule("rst.example");
        for (index, port) in [41_100u16, 41_101].into_iter().enumerate() {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 61, Duration::ZERO);
            let verdict = state.on_reset(f, 63, Duration::from_millis(1));
            if index == 0 {
                assert_eq!(verdict, None);
            } else {
                assert_eq!(verdict, Some(Verdict::TlsFailing));
                assert_ne!(verdict, Some(Verdict::InjectedReset));
            }
        }
    }

    #[test]
    fn a_local_rst_issues_no_verdict() {
        let mut state = VerdictState::new();
        let r = rule("local.example");
        for port in [41_200u16, 41_201] {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 59, Duration::ZERO);
            assert_eq!(
                state.on_reset(f, 64, Duration::from_millis(1)),
                None,
                "local RST must not feed a strategy verdict"
            );
        }
    }

    #[test]
    fn a_timeout_after_a_request_with_small_server_bytes_is_throttled() {
        let mut state = VerdictState::new();
        let r = rule("video.example");
        let mut last = None;
        for (index, port) in [41_300u16, 41_301].into_iter().enumerate() {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
            assert!(
                state
                    .on_client_app_data(f, 30_000, 700, Duration::from_millis(1))
                    .first_payload
            );
            assert_eq!(
                state.on_app_bytes(f, 2 * 1024, Duration::from_millis(2)),
                None
            );
            last = state.on_timeout(f, Duration::from_millis(3));
            if index == 0 {
                assert_eq!(last, None);
            }
        }
        assert_eq!(last, Some(Verdict::Throttled));
    }

    #[test]
    fn a_timeout_after_finished_only_is_not_tls_failing() {
        let mut state = VerdictState::new();
        let f = flow(41_400);
        let r = rule("finished.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        assert!(
            !state
                .on_client_app_data(f, 30_000, 60, Duration::from_millis(1))
                .first_payload
        );
        assert_eq!(state.on_timeout(f, Duration::from_millis(2)), None);
    }

    #[test]
    fn a_retransmit_after_payload_with_small_bytes_is_throttled() {
        let mut state = VerdictState::new();
        let r = rule("retransmit.example");
        let mut last = None;
        for (index, port) in [41_500u16, 41_501].into_iter().enumerate() {
            let f = flow(port);
            open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
            assert!(
                state
                    .on_client_app_data(f, 30_000, 700, Duration::from_millis(1))
                    .first_payload
            );
            assert_eq!(state.on_app_bytes(f, 1024, Duration::from_millis(2)), None);
            last = state.on_retransmit(f, Duration::from_millis(3));
            if index == 0 {
                assert_eq!(last, None);
            }
        }
        assert_eq!(last, Some(Verdict::Throttled));
    }

    #[test]
    fn a_new_syn_seq_replaces_a_reused_four_tuple() {
        let mut state = VerdictState::new();
        let f = flow(41_600);
        let r = rule("reuse.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        assert_eq!(state.on_app_bytes(f, 4096, Duration::from_millis(1)), None);
        assert!(state.conns.entry(f).is_some());
        assert!(state.on_syn(f, server_ip(), 200, Duration::from_millis(2)));
        assert!(state.conns.entry(f).is_none());
        let attempt = state.attempts.get(&f).expect("attempt");
        assert_eq!(attempt.synack_at, None);
        assert_eq!(attempt.synack_ttl, None);
        assert_eq!(state.on_app_bytes(f, 4096, Duration::from_millis(3)), None);
        assert_eq!(state.late_events(), 1);
    }

    #[test]
    fn a_late_event_after_retention_has_no_evidence() {
        let mut state = VerdictState::new();
        let f = flow(41_700);
        let r = rule("late.example");
        open_flow(&mut state, f, &r, "tls_fake_sni", 47, Duration::ZERO);
        state.prune(DEFAULT_CONN_TTL + Duration::from_secs(1));
        assert_eq!(state.on_app_bytes(f, 1024, Duration::from_secs(602)), None);
        assert_eq!(state.late_events(), 1);
    }

    #[test]
    fn a_flow_without_synack_never_yields_tls_failing() {
        let mut state = VerdictState::new();
        let r = rule("nosynack.example");
        for port in [41_800u16, 41_801] {
            let f = flow(port);
            state.on_hello(f, r.clone(), strategy("tls_fake_sni"), Duration::ZERO);
            assert_eq!(state.on_timeout(f, Duration::from_millis(1)), None);
            assert_eq!(state.on_reset(f, 63, Duration::from_millis(2)), None);
        }
        assert!(state.strategies.is_empty());
    }

    #[test]
    fn four_certificate_alerts_make_the_ip_intercepted() {
        let mut state = VerdictState::new();
        let ip = server_ip();
        let mut verdicts = Vec::new();
        for index in 0..4u16 {
            let f = flow(42_000 + index);
            state.on_syn(f, ip, 100, Duration::ZERO);
            state.on_synack(f, ip, 47, Duration::from_millis(1));
            state.on_hello(
                f,
                rule(&format!("host{index}.example")),
                strategy("tls_fake_sni"),
                Duration::from_millis(2),
            );
            verdicts.push(state.on_client_cert_alert(f, Duration::from_millis(3)));
        }
        assert!(verdicts[..3].iter().all(Option::is_none));
        assert_eq!(verdicts[3], Some(Verdict::Intercepted));
        assert!(state.intercepted(ip, Duration::from_millis(4)));
    }

    #[test]
    fn strategy_and_endpoint_maps_are_bounded() {
        let mut state = VerdictState::with_limits(2, 2);
        let ip = server_ip();
        let mut port = 43_000u16;
        for index in 0..4u16 {
            let f = flow(port);
            port += 1;
            state.on_syn(f, ip, 100, Duration::ZERO);
            state.on_synack(f, ip, 47, Duration::ZERO);
            state.on_hello(
                f,
                rule("same.example"),
                strategy(&format!("s{index}")),
                Duration::ZERO,
            );
            state.on_server_hello(f, Duration::ZERO);
            assert_eq!(
                state.on_app_bytes(
                    f,
                    HEALTHY_BYTES as usize,
                    Duration::from_secs(u64::from(index))
                ),
                Some(Verdict::Healthy)
            );
        }
        assert_eq!(state.strategies.len(), 1);
        assert_eq!(state.strategies.values().next().expect("endpoint").len(), 2);

        for index in 0..4u16 {
            let f = flow(port);
            port += 1;
            let name = format!("host{index}.example");
            state.on_syn(f, ip, 100, Duration::ZERO);
            state.on_synack(f, ip, 47, Duration::ZERO);
            state.on_hello(f, rule(&name), strategy("s"), Duration::ZERO);
            state.on_server_hello(f, Duration::ZERO);
            assert_eq!(
                state.on_app_bytes(
                    f,
                    HEALTHY_BYTES as usize,
                    Duration::from_secs(10 + u64::from(index))
                ),
                Some(Verdict::Healthy)
            );
        }
        assert_eq!(state.strategies.len(), 2);
    }

    #[test]
    fn out_of_order_head_and_spanning_segment_account_all_new_bytes() {
        // Head ending inside the window: [1000, 1060) then [940, 1010)
        // adds 60 new head bytes before prev_start (not the 10 overlap bytes).
        let mut head = ConnEvidence::new(strategy("tls_fake_sni"), 40_420, Duration::ZERO);
        head.add_client_app_data(1_000, 60, Duration::from_secs(1));
        let outcome = head.add_client_app_data(940, 70, Duration::from_secs(2));
        assert!(!outcome.retransmit);
        assert_eq!(head.client_app_bytes, 120);
        assert_eq!(head.client_app_records, 2);

        // Segment spanning the entire window: [1000, 1060) then [940, 1090)
        // adds 60 head bytes before prev_start + 30 tail bytes after prev_end.
        let mut span = ConnEvidence::new(strategy("tls_fake_sni"), 40_421, Duration::ZERO);
        span.add_client_app_data(1_000, 60, Duration::from_secs(1));
        let outcome = span.add_client_app_data(940, 150, Duration::from_secs(2));
        assert!(!outcome.retransmit);
        assert_eq!(span.client_app_bytes, 150);
    }

    #[test]
    fn goodput_judge_respects_window_thresholds_and_client_pause() {
        let mut tcp = GoodputJudge::new(GoodputTransport::Tcp, Duration::ZERO);
        tcp.add_bytes(300 * 1024, 1_000);
        // Окно ещё не набрало 3 s.
        assert_eq!(
            tcp.evaluate(Duration::from_secs(2), None),
            GoodputOutcome::InsufficientWindow
        );
        // На 3 s набран пик >= 200 KB (100 KB/s * 3 s = 300 KB).
        let healthy = tcp.evaluate(Duration::from_secs(3), None);
        assert_eq!(healthy, GoodputOutcome::Healthy { bps: 100 * 1024 });
        assert_eq!(tcp.peak_bps(), 100 * 1024);

        // Пауза пользователя: client_bytes == 0 не вызывает троттлинг или обвал.
        tcp.add_bytes(0, 0);
        assert_eq!(
            tcp.evaluate(Duration::from_secs(6), Some(500 * 1024)),
            GoodputOutcome::ClientPaused
        );

        // Малый порог QUIC: 16 KB достаточно для Healthy.
        let mut quic = GoodputJudge::new(GoodputTransport::Quic, Duration::ZERO);
        quic.add_bytes(16 * 1024, 64);
        assert!(matches!(
            quic.evaluate(Duration::from_secs(3), None),
            GoodputOutcome::Healthy { .. }
        ));
    }

    #[test]
    fn goodput_judge_detects_own_collapse_and_compares_alternative_rate() {
        let mut judge = GoodputJudge::new(GoodputTransport::Tcp, Duration::ZERO);
        // Пик: 1.5 MB / 3 s = 512 KB/s.
        judge.add_bytes(1_536 * 1024, 2_048);
        assert!(matches!(
            judge.evaluate(Duration::from_secs(3), None),
            GoodputOutcome::Healthy { bps } if bps == 512 * 1024
        ));

        // Падение до 30 KB / 3 s = 10 KB/s (< 25% от 512 KB/s и < 100 KB/s).
        judge.add_bytes(30 * 1024, 512);
        let collapse_better_alt = judge.evaluate(Duration::from_secs(6), Some(200 * 1024));
        assert_eq!(
            collapse_better_alt,
            GoodputOutcome::OwnCollapse {
                current_bps: 10 * 1024,
                peak_bps: 512 * 1024,
                alternative_bps: Some(200 * 1024),
                decisive: true,
            }
        );

        // Альтернатива хуже текущей: decisive == false.
        judge.add_bytes(30 * 1024, 512);
        let collapse_worse_alt = judge.evaluate(Duration::from_secs(9), Some(5 * 1024));
        assert_eq!(
            collapse_worse_alt,
            GoodputOutcome::OwnCollapse {
                current_bps: 10 * 1024,
                peak_bps: 512 * 1024,
                alternative_bps: Some(5 * 1024),
                decisive: false,
            }
        );
    }

    #[test]
    fn dpi_redirect_validates_status_and_location() {
        assert!(DpiRedirect::new(200, "http://block.local").is_none());
        assert!(DpiRedirect::new(301, "http://block.local").is_none());
        assert!(DpiRedirect::new(302, "   ").is_none());
        assert!(DpiRedirect::new(302, "http://block.local\r\nInjected: 1").is_none());
        assert!(DpiRedirect::new(307, "http://block.local\0x").is_none());

        let r302 = DpiRedirect::new(302, "http://block.isp/deny").unwrap();
        assert_eq!(r302.status, 302);
        assert_eq!(r302.label(), DPI_REDIRECT_LABEL);

        let r307 = DpiRedirect::new(307, "https://stub.isp/").unwrap();
        assert_eq!(r307.status, 307);
    }

    #[test]
    fn dpi_redirect_verdict_records_failure_and_ban() {
        assert!(Verdict::DpiRedirect.is_negative());
        let mut ev = StrategyEvidence::default();
        assert_eq!(
            ev.record_failure(40_100, Verdict::DpiRedirect, Duration::from_secs(1)),
            None
        );
        assert_eq!(ev.failed_ports(Duration::from_secs(1)), 1);
        assert_eq!(
            ev.record_failure(40_101, Verdict::DpiRedirect, Duration::from_secs(2)),
            Some(Verdict::DpiRedirect)
        );
        assert_eq!(ev.ban_reason, Some(Verdict::DpiRedirect));
        assert!(ev.is_banned(Duration::from_secs(2)));

        let mut guarded = StrategyEvidence::default();
        guarded.record_healthy(Duration::from_secs(1));
        assert_eq!(
            guarded.record_failure(40_200, Verdict::DpiRedirect, Duration::from_secs(2)),
            None
        );
        assert_eq!(
            guarded.record_failure(40_201, Verdict::DpiRedirect, Duration::from_secs(3)),
            None
        );
        assert!(!guarded.is_banned(Duration::from_secs(3)));
    }
}
