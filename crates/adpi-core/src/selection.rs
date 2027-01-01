//! Политика выбора стратегии и селектор на её основе.
//!
//! SelectionPolicy задаёт порог hysteresis, minimum dwell time, минимум
//! наблюдений, часовой бюджет переключений и пороги breaker. Selector держит
//! состояния доменов, глобальный breaker и привязку активных потоков.
//!
//! Привязка потока (pinning) не даёт сменить стратегию посреди handshake:
//! решение фиксируется на первом пакете потока и снимается вызовом
//! complete_handshake. Смена стратегии применяется только к новым потокам.
//!
//! Всё детерминировано: время приходит параметром, ввода-вывода нет.
//!
//! # Отклонения от спеки (осознанные, не забытые)
//!
//! - Breaker срабатывает на серию отказов, а не на буквальный счётчик
//!   «3 отказа за 60 s»: успех очищает окно. Подробности в breaker.rs.
//!
//! # Карантин
//!
//! Карантин — не отдельное состояние и не второй источник истины. Он читается
//! из Open-состояния доменных breaker'ов: стратегия карантинирована ровно до
//! cooldown deadline, и снять карантин может только сам breaker. Если все
//! кандидаты домена в Open, селектор возвращает Decision::Quarantine с остатком
//! ближайшего cooldown; pipeline обрабатывает Quarantine так же, как Direct.
//!
//! # Бюджет проб
//!
//! Каждая выдача пробы (exploration, recovering fallback и half-open
//! восстановление) расходует одну попытку из rolling-бюджета домена. Когда
//! бюджет исчерпан, Probe не выдаётся: селектор применяет здоровую текущую
//! стратегию или возвращает Direct/Quarantine, но никогда не обходит лимит.
//! Окно совпадает с switch_window, а config apply меняет лимит, не стирая
//! записанные попытки.
//!
//! # Завершение handshake
//!
//! `complete_handshake` только снимает привязку. Он не выносит приговор
//! выданной пробе: молчаливое завершение не является отказом. Исход сообщается
//! отдельно через record_success/record_failure. Освобождается только та проба,
//! дедлайн которой записан в самом pin: позднее завершение старого потока не
//! должно снимать токен новой пробы, выданной после cooldown.
//!
//! Наблюдённый pipeline-ом HandshakeOutcome приходит в record_outcome и только
//! там превращается в success/failure для EWMA, Wilson bound, серии отказов и
//! breaker'ов. Пока администратор явно не включил auto_switch, исходы
//! игнорируются: конфигурация не может включить адаптацию молча.
//!
//! # Историческая справка: снятые review-находки
//!
//! Третий независимый review (отчёт вокруг 1e3f2c3) перечислял три concern'а,
//! которые больше не соответствуют коду: глобальный breaker считает сырые
//! отказы, а не trip-события доменов; pin-карта имеет TTL и capacity; а
//! `Decision::Probe` действительно эмитится. Актуальными остаются только
//! задокументированное отклонение M8 (серия отказов вместо буквального окна).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, StrategyId};

use crate::metric_names::STRATEGY_SWITCH_METRIC;
use crate::rules::{RuleCandidates, RuleKey};
use crate::traits::{
    Controller, FlowProbeOwnership, HandshakeOutcome, IpFlowDecision, MetricsDebug,
};

use crate::breaker::{
    Breaker, BreakerConfig, CircuitBreaker, DEFAULT_MAX_SWITCHES_PER_HOUR, DEFAULT_SWITCH_WINDOW,
};
use crate::classify::ClassificationEvidence;
use crate::domain_state::{
    DomainState, ProbeOwnership, RankPrior, SwitchHoldReason, WouldSwitch, WouldSwitchReason,
};
use crate::learned::{
    LearnedApplyReport, LearnedSeed, RankObservation, RankSnapshot, LEARNED_CLOCK_SKEW,
};
use crate::scoring::{AttemptOutcome, MIN_SCORE_SAMPLES};
use crate::verdicts::{DpiRedirect, Verdict, DEFAULT_VERDICT_WINDOW, DPI_REDIRECT_LABEL};

/// Число разных достижимых хостов, после которого накладывается план-широкий штраф.
pub const PLAN_WIDE_HOST_THRESHOLD: usize = 2;

/// Порог устойчивого преимущества по умолчанию.
///
/// Кандидат должен превышать текущую стратегию больше чем на эту величину.
/// Значение — стартовая гипотеза до измерений на реальном трафике.
pub const DEFAULT_HYSTERESIS: f64 = 0.05;

/// Minimum dwell time по умолчанию: стратегия живёт не меньше минуты.
pub const DEFAULT_MIN_DWELL: Duration = Duration::from_secs(60);

/// Бюджет проб на домен в окне по умолчанию.
pub const DEFAULT_MAX_PROBES_PER_DOMAIN_PER_HOUR: u32 = 12;

/// Жёсткий верхний предел бюджета проб независимо от конфигурации.
pub const MAX_PROBES_PER_DOMAIN_PER_HOUR: u32 = 60;

/// Вердикт последней доменной пробы.
///
/// None — пробы ещё не было или она была снята без вердикта (complete_handshake
/// не является отказом). Timeout отделён от Failure, чтобы status показывал
/// именно истечение probe deadline, а не любой отказ.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Проба ещё не дала вердикта.
    #[default]
    None,
    /// Handshake завершился успешно.
    Success,
    /// Handshake завершился явным отказом (RST/retransmit).
    Failure,
    /// Probe deadline истёк без исхода.
    Timeout,
}

impl ProbeOutcome {
    /// Возвращает машинное имя для status/JSON.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Timeout => "timeout",
        }
    }
}

/// Число суммарных отказов, открывающих глобальный breaker.
pub const DEFAULT_GLOBAL_BREAKER_FAILURES: u32 = 12;

/// Ёмкость карты привязок потоков по умолчанию.
pub const DEFAULT_PIN_CAPACITY: usize = 4_096;

/// TTL привязки потока по умолчанию.
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(120);

/// Ёмкость карты состояний доменов по умолчанию.
pub const DEFAULT_DOMAIN_CAPACITY: usize = 4_096;

/// Минимальный TTL тестового override (калибровка).
pub const MIN_TEST_OVERRIDE_TTL: Duration = Duration::from_secs(1);

/// Максимальный TTL тестового override (калибровка).
pub const MAX_TEST_OVERRIDE_TTL: Duration = Duration::from_secs(15);

/// Ограничение числа активных потоков, отмеченных тестовым override.
const OVERRIDE_FLOWS_CAPACITY: usize = 1_024;

/// Максимальное время жизни записи в `override_flows` при потере FIN/RST.
const OVERRIDE_FLOW_TTL: Duration = Duration::from_secs(120);

/// TTL состояния домена по умолчанию.
///
/// Домен, по которому не было решений или исходов дольше этого срока,
/// удаляется: история нужна для адаптации, а не для вечного хранения.
pub const DEFAULT_DOMAIN_TTL: Duration = Duration::from_secs(3_600);

/// Причина последней настоящей смены стратегии домена.
///
/// Начальный выбор кандидата и починка списка после смены конфигурации
/// сменой не считаются и причины не получают.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchReason {
    /// Текущая стратегия была заблокирована breaker'ом, и выбран лучший
    /// доступный кандидат (recovering-переход).
    BreakerRecovery,
    /// Кандидат доказал устойчивое преимущество над текущей стратегией
    /// сверх hysteresis при истёкшем dwell time.
    SustainedAdvantage,
    /// Breaker текущей стратегии открыт, а пассивный failover разрешён:
    /// выбран следующий по конфигурации незаблокированный кандидат без
    /// сравнения оценок.
    BreakerFailover,
}

impl SwitchReason {
    /// Возвращает машинное имя причины для status/doctor.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BreakerRecovery => "breaker_recovery",
            Self::SustainedAdvantage => "sustained_advantage",
            Self::BreakerFailover => "breaker_failover",
        }
    }
}

/// Наблюдаемое состояние выбора одного домена.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSelection {
    /// Домен, к которому относится состояние.
    ///
    /// Для IPv4-правила это display-label `ip-<address>`; поле
    /// [`DomainSelection::ipv4`] отличает его от реального домена с тем же
    /// именем.
    pub domain: DomainName,
    /// IPv4-адрес, когда состояние создано CIDR-правилом.
    ///
    /// None для обычного домена, даже если его текст выглядит как
    /// `ip-203.0.113.7`. Поле additive: старые потребители status
    /// продолжают читать `domain`.
    pub ipv4: Option<Ipv4Addr>,
    /// Активная стратегия домена; None, пока домен не выбрал кандидата.
    pub active_strategy: Option<StrategyId>,
    /// Причина последней настоящей смены стратегии.
    pub last_switch_reason: Option<SwitchReason>,
    /// Источник классификации имени домена (`ClassificationEvidence::label()`).
    pub name_source: Option<&'static str>,
    /// Число настоящих смен стратегии за всё время жизни состояния.
    pub switches: u64,
    /// Число проб, израсходованных в текущем rolling-окне.
    pub probe_attempts: u32,
    /// Остаток бюджета проб в текущем окне.
    pub probe_budget_remaining: u32,
    /// Стратегии в карантине и остаток cooldown в детерминированном порядке.
    pub quarantined: Vec<(StrategyId, Duration)>,
    /// Вердикт последней доменной пробы.
    pub last_probe_outcome: ProbeOutcome,
    /// Что сделала бы реальная смена из-за вердикта или breaker'а.
    ///
    /// Shadow-измерение: решение по пакетам остаётся прежним.
    pub would_switch: Option<WouldSwitch>,
    /// Причина удержания текущей стратегии, рассчитанная при публикации снимка.
    pub switch_hold_reason: Option<SwitchHoldReason>,
    /// Остаток часового бюджета переключений домена на момент снимка.
    pub switch_budget_remaining: u32,
    /// Остаток minimum dwell time в целых секундах на момент снимка.
    pub dwell_remaining_secs: u64,
    /// Активна ли защита свежего успеха (`success_guard`).
    pub success_guard_active: bool,
    /// Остаток экспоненциального backoff свипа в целых секундах.
    pub sweep_backoff_remaining_secs: u64,
    /// Накопленные счётчики по кандидатам, отсортированные по strategy id.
    pub strategies: Vec<StrategySelection>,
    /// True, когда список strategies ограничен для status.
    pub strategies_truncated: bool,
    /// Post-hello traffic summary projected from the traffic ledger.
    ///
    /// Presentation only: selection and verdict code never read it. Full
    /// counters and per-cell loss reasons live in the paginated export.
    pub traffic: DomainTraffic,
    /// Loss reasons of the matching traffic cells, never mixed into bytes.
    pub traffic_losses: BTreeMap<TrafficAttribution, u64>,
}

/// Per-domain traffic attributed by the packet path.
///
/// Directions are kept apart: a client upload and a server download carry
/// different DPI evidence, so they are never summed. Only payload observed
/// after the handshake text is counted (after the ClientHello for the client
/// direction, after the ServerHello for the server direction); the hello
/// itself is classified, not traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainTraffic {
    /// Outbound data packets attributed after the ClientHello.
    pub client_packets: u64,
    /// Outbound payload bytes attributed after the ClientHello.
    pub client_bytes_after_hello: u64,
    /// Inbound data packets attributed after the ServerHello.
    pub server_packets: u64,
    /// Inbound payload bytes attributed after the ServerHello.
    pub server_bytes_after_hello: u64,
    /// Whether the counters are measured or why they are not.
    pub attribution: Option<TrafficAttribution>,
    /// True when a counter was clamped at u64::MAX.
    pub saturated: bool,
}

impl DomainTraffic {
    /// Records one outbound payload observed after the ServerHello.
    pub fn attribute_client(&mut self, bytes: usize) {
        self.client_packets = self.client_packets.saturating_add(1);
        match self
            .client_bytes_after_hello
            .checked_add(u64::try_from(bytes).unwrap_or(u64::MAX))
        {
            Some(total) => self.client_bytes_after_hello = total,
            None => {
                // A clamp is never silent: the flag tells the export that the
                // number is a lower bound.
                self.client_bytes_after_hello = u64::MAX;
                self.saturated = true;
            }
        }
    }

    /// Records one inbound payload observed after the ServerHello.
    pub fn attribute_server(&mut self, bytes: usize) {
        self.server_packets = self.server_packets.saturating_add(1);
        match self
            .server_bytes_after_hello
            .checked_add(u64::try_from(bytes).unwrap_or(u64::MAX))
        {
            Some(total) => self.server_bytes_after_hello = total,
            None => {
                self.server_bytes_after_hello = u64::MAX;
                self.saturated = true;
            }
        }
    }

    /// Merges another accumulator and flags any clamp explicitly.
    ///
    /// The saturation flag never comes back down: once a counter is a lower
    /// bound, the merged value is one too.
    pub fn merge(&mut self, other: Self) {
        merge_counter(
            &mut self.client_packets,
            other.client_packets,
            &mut self.saturated,
        );
        merge_counter(
            &mut self.client_bytes_after_hello,
            other.client_bytes_after_hello,
            &mut self.saturated,
        );
        merge_counter(
            &mut self.server_packets,
            other.server_packets,
            &mut self.saturated,
        );
        merge_counter(
            &mut self.server_bytes_after_hello,
            other.server_bytes_after_hello,
            &mut self.saturated,
        );
        self.saturated |= other.saturated;
        if other.is_attributed() {
            self.mark_attributed();
        }
    }

    /// Marks the counters as measured for an attributed flow.
    pub fn mark_attributed(&mut self) {
        self.attribution = Some(TrafficAttribution::Attributed);
    }

    /// Records why no bytes could be attributed.
    ///
    /// The counters stay zero and are never reported as a measured zero.
    pub fn mark_unattributed(&mut self, reason: TrafficAttribution) {
        debug_assert_ne!(reason, TrafficAttribution::Attributed);
        self.attribution = Some(reason);
    }

    /// True only when the flow was classified and a ServerHello was observed.
    ///
    /// False means the counters are unknown, not zero: the export reports the
    /// attribution reason instead of a number.
    #[must_use]
    pub const fn is_attributed(&self) -> bool {
        matches!(self.attribution, Some(TrafficAttribution::Attributed))
    }
}

/// Why a flow's post-hello bytes were or were not attributed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrafficAttribution {
    /// Classified to an exact host+IP and a ServerHello was observed.
    Attributed,
    /// No ServerHello was observed for the flow.
    NoHello,
    /// The flow never matched an allowlist host.
    Unclassified,
    /// The flow state was evicted before the traffic was read.
    Evicted,
    /// The flow outlived its 120 s hint; bytes may be missing.
    IdleGap,
    /// The flow is IPv6, which the traffic ledger does not key.
    Ipv6,
    /// The event arrived after its flow state was dropped.
    LateEvent,
}

/// Adds one counter and records a clamp instead of hiding it.
fn merge_counter(target: &mut u64, value: u64, saturated: &mut bool) {
    match target.checked_add(value) {
        Some(total) => *target = total,
        None => {
            *target = u64::MAX;
            *saturated = true;
        }
    }
}

impl TrafficAttribution {
    /// Stable machine label used by status and the export.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Attributed => "attributed",
            Self::NoHello => "no_hello",
            Self::Unclassified => "unclassified",
            Self::Evicted => "evicted",
            Self::IdleGap => "idle_gap",
            Self::Ipv6 => "ipv6",
            Self::LateEvent => "late_event",
        }
    }
}
/// Bounded traffic summary attached to a selection status.
///
/// Filled by the traffic ledger on the packet thread and projected into
/// [`SelectionStatus`] by the control plane. Presentation only: the selector
/// never reads it back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionTraffic {
    /// Per-rule measured summary.
    pub domains: BTreeMap<RuleKey, DomainTraffic>,
    /// Per-rule loss reasons, never mixed into the bytes.
    pub losses: BTreeMap<RuleKey, BTreeMap<TrafficAttribution, u64>>,
    /// Global loss reasons that belong to no rule.
    pub global_losses: BTreeMap<TrafficAttribution, u64>,
}

impl SelectionTraffic {
    /// Fills the presentation fields of a status snapshot.
    ///
    /// One-way projection: no decision field is touched and the selector
    /// never reads the result back.
    pub fn project(&self, status: &mut SelectionStatus) {
        for selection in &mut status.domains {
            let rule = match selection.ipv4 {
                Some(ip) => RuleKey::ipv4(ip),
                None => RuleKey::domain(selection.domain.clone()),
            };
            selection.traffic = self.domains.get(&rule).copied().unwrap_or_default();
            selection.traffic_losses = self.losses.get(&rule).cloned().unwrap_or_default();
        }
        status.traffic_losses.clone_from(&self.global_losses);
    }
}

/// Счётчики одной стратегии домена для status/doctor.
///
/// Имена доменов в телеметрию не попадают: запись существует только внутри
/// снимка выбора, который и так содержит домен.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrategySelection {
    /// Идентификатор стратегии.
    pub strategy: StrategyId,
    /// Число учтённых handshake-попыток.
    pub attempts: u64,
    /// Число успешных попыток.
    pub successes: u64,
    /// Успешность в parts-per-million; None, пока попыток не было.
    pub success_ppm: Option<u32>,
    /// EWMA задержки handshake в микросекундах; None без попыток.
    pub ttfb_micros: Option<u64>,
}

/// Максимум стратегий одного домена в status.
pub const SELECTION_STATUS_MAX_STRATEGIES: usize = 8;

/// Снимок адаптивного выбора для status/doctor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionStatus {
    /// True, только когда администратор явно включил автоматические смены.
    pub auto_switch: bool,
    /// Момент снимка в монотонных секундах процесса.
    ///
    /// Нужен сервису для возраста would-switch: абсолютное время расчёта из
    /// packet thread нельзя сравнить с часами control plane.
    pub now: Duration,
    /// Состояния доменов в детерминированном порядке.
    pub domains: Vec<DomainSelection>,
    /// Global loss reasons that belong to no domain.
    pub traffic_losses: BTreeMap<TrafficAttribution, u64>,
}

#[derive(Debug, Default)]
struct PublishedSelection {
    generation: u64,
    status: SelectionStatus,
}

/// Дешёвый маркер полей status, меняющихся помимо switches.
///
/// В отличие от первых версий он включает time-derived значения: остаток
/// cooldown в целых секундах и остаток бюджета проб в текущем окне. Иначе
/// публикация замирала бы на последнем событии: breaker истёк, окно проб
/// провернулось, а generation осталась прежней. Секундная гранулярность
/// ограничивает копирование списка доменов одним разом в секунду, а не на
/// каждом пакете.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StatusMarker {
    probe_attempts: u32,
    probe_budget_remaining: u32,
    last_probe_outcome: ProbeOutcome,
    quarantined: Vec<(StrategyId, u64)>,
    // Время расчёта сюда не входит: иначе каждый новый поток при живом бане
    // поднимал бы generation и пересобирал весь status на packet thread.
    would_switch: Option<(StrategyId, WouldSwitchReason, &'static str, u32)>,
}

/// Последнее наблюдённое IP-состояние, глушащее смену.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct IpVerdictState {
    tcp_failing: bool,
    intercepted: bool,
    observed_at: Duration,
}

/// Временное переопределение стратегии для одного домена при калибровке.
///
/// Истекает по двум независимым границам: `expires_at_instant` гарантирует
/// жёсткий настенный потолок в production (даже при простое), а
/// `first_clock + ttl` обеспечивает детерминированное истечение в unit-тестах
/// с `FakeClock`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TestOverride {
    domain: DomainName,
    strategy: Option<StrategyId>,
    ttl: Duration,
    expires_at_instant: Instant,
    first_clock: Option<Duration>,
}

/// Проверяет совпадение домена с тестовым override.
///
/// Семантика: override для `target` совпадает с точным именем `target` и с
/// любым его строгим поддоменом по границе DNS-метки (`youtube.com` совпадает с
/// `youtube.com` и `www.youtube.com`, но не с `myyoutube.com`; `www.youtube.com`
/// не совпадает с `youtube.com`).
fn override_matches_domain(target: &DomainName, candidate: &DomainName) -> bool {
    let target_str = target.as_str();
    let candidate_str = candidate.as_str();
    if candidate_str == target_str {
        return true;
    }
    candidate_str.len() > target_str.len()
        && candidate_str.ends_with(target_str)
        && candidate_str.as_bytes()[candidate_str.len() - target_str.len() - 1] == b'.'
}

/// Потокобезопасный снимок выбора, разделяемый data path и control plane.
///
/// Селектор живёт в packet thread и не является Send; контроллер публикует
/// сюда последний снимок активных стратегий и причин смен, а сервис читает
/// его для status/doctor. Переключатель auto_switch — обычный atomic: его
/// меняет только явная административная команда, не RuntimePolicy.
#[derive(Debug)]
pub struct SelectionRuntime {
    auto_switch: AtomicBool,
    published: Mutex<PublishedSelection>,
    /// Последний снимок ранга для персистентности learned-state.
    ///
    /// Селектор не является Send и живёт в packet thread; снимок позволяет
    /// writer'у сервиса забрать rank без доступа к самому селектору.
    rank: Mutex<RankSnapshot>,
    /// Last traffic summary published by the packet thread.
    traffic: Mutex<SelectionTraffic>,
    /// Активный тестовый override калибровки, задаваемый control plane.
    test_override: Mutex<Option<TestOverride>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishPolicy {
    IfNewer,
    ForceSameOrNewer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishOutcome {
    Published,
    SkippedStale,
}

impl SelectionRuntime {
    /// Создаёт runtime с выключенным автоматическим переключением.
    #[must_use]
    pub fn new() -> Self {
        Self {
            auto_switch: AtomicBool::new(false),
            published: Mutex::new(PublishedSelection::default()),
            rank: Mutex::new(RankSnapshot::default()),
            traffic: Mutex::new(SelectionTraffic::default()),
            test_override: Mutex::new(None),
        }
    }

    /// Устанавливает временный тестовый override стратегии для домена.
    ///
    /// `strategy = None` означает `"direct"`, `Some(id)` — принудительное
    /// применение указанной стратегии в обход allowlist, `DomainState` и
    /// breaker'ов. Override совпадает с точным `domain` и его строгими
    /// поддоменами (`youtube.com` -> `youtube.com`, `www.youtube.com`).
    ///
    /// Нулевой `ttl` сбрасывает override; ненулевой ограничивается сверху
    /// [`MAX_TEST_OVERRIDE_TTL`].
    pub fn set_test_override(
        &self,
        domain: DomainName,
        strategy: Option<StrategyId>,
        ttl: Duration,
    ) {
        let mut guard = self
            .test_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ttl.is_zero() {
            *guard = None;
            return;
        }
        let ttl = ttl.min(MAX_TEST_OVERRIDE_TTL);
        *guard = Some(TestOverride {
            domain,
            strategy,
            ttl,
            expires_at_instant: Instant::now() + ttl,
            first_clock: None,
        });
    }

    /// Сбрасывает активный тестовый override, если он установлен.
    pub fn clear_test_override(&self) {
        *self
            .test_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Возвращает решение активного тестового override для `domain` на момент `now`.
    ///
    /// Если TTL истёк по `Instant::now()` или по `first_clock + ttl`, override
    /// автоматически удаляется и метод возвращает `None`.
    #[must_use]
    pub fn active_override_for(&self, domain: &DomainName, now: Duration) -> Option<Decision> {
        let mut guard = self
            .test_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = guard.as_mut()?;
        if Instant::now() >= active.expires_at_instant {
            *guard = None;
            return None;
        }
        let first_clock = *active.first_clock.get_or_insert(now);
        if now.saturating_sub(first_clock) >= active.ttl {
            *guard = None;
            return None;
        }
        if !override_matches_domain(&active.domain, domain) {
            return None;
        }
        Some(match &active.strategy {
            Some(id) => Decision::Apply(id.clone()),
            None => Decision::Direct,
        })
    }

    /// Возвращает текущее состояние административного переключателя.
    #[must_use]
    pub fn auto_switch(&self) -> bool {
        self.auto_switch.load(Ordering::SeqCst)
    }

    /// Включает или выключает запись handshake-исходов в селектор.
    ///
    /// Вызывается только из явной административной команды. Значение не
    /// приходит из конфигурации и не выводится из RuntimePolicy.
    pub fn set_auto_switch(&self, enabled: bool) {
        self.auto_switch.store(enabled, Ordering::SeqCst);
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        published.status.auto_switch = enabled;
    }

    /// Возвращает последний опубликованный снимок выбора.
    ///
    /// The traffic summary is projected at read time: it changes on its own
    /// cadence and must not look stale until an unrelated publish.
    #[must_use]
    pub fn status(&self) -> SelectionStatus {
        let mut status = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status
            .clone();
        self.project_traffic(&mut status);
        status
    }

    /// Publishes the traffic summary read from the packet thread.
    ///
    /// One-way presentation data: the selector never reads it back.
    pub fn publish_traffic(&self, traffic: SelectionTraffic) {
        *self
            .traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = traffic;
    }

    /// Projects the last traffic summary into a status snapshot.
    pub fn project_traffic(&self, status: &mut SelectionStatus) {
        self.traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .project(status);
    }

    /// Возвращает последний опубликованный снимок ранга.
    #[must_use]
    pub fn rank_snapshot(&self) -> RankSnapshot {
        self.rank
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Публикует снимок ранга для writer'а сервиса.
    ///
    /// Вызывается packet thread вместе со снимком выбора; writer только
    /// читает. Пустой снимок валиден: он означает, что оценок ещё нет.
    pub fn publish_rank(&self, snapshot: RankSnapshot) {
        *self
            .rank
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snapshot;
    }

    fn needs_publish(&self, generation: u64) -> bool {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
            != generation
    }

    fn publish_with_policy(
        &self,
        generation: u64,
        status: SelectionStatus,
        policy: PublishPolicy,
    ) -> PublishOutcome {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_publish = match policy {
            PublishPolicy::IfNewer => generation > published.generation,
            PublishPolicy::ForceSameOrNewer => generation >= published.generation,
        };
        if !should_publish {
            return PublishOutcome::SkippedStale;
        }
        published.generation = generation;
        published.status = status;
        // The admin gate can change between snapshot construction and this
        // lock. The atomic is authoritative, so status never reports a stale
        // flag that disagrees with the controller's record_outcome gate.
        published.status.auto_switch = self.auto_switch.load(Ordering::SeqCst);
        PublishOutcome::Published
    }
}

impl Default for SelectionRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Настройки адаптивного выбора стратегии.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SelectionPolicy {
    /// Минимальное преимущество кандидата над текущей стратегией.
    pub hysteresis: f64,
    /// Минимальное время жизни стратегии до следующей смены.
    pub min_dwell: Duration,
    /// Минимум наблюдений, после которого стратегия участвует в выборе.
    pub min_samples: u64,
    /// Максимум переключений на домен за окно.
    pub max_switches_per_domain_per_hour: u32,
    /// Окно бюджета переключений; оно же окно бюджета проб.
    pub switch_window: Duration,
    /// Максимум проб на домен за окно.
    pub max_probes_per_domain_per_hour: u32,
    /// Пороги breaker отдельной стратегии.
    pub breaker: BreakerConfig,
    /// Пороги глобального breaker.
    pub global_breaker: BreakerConfig,
    /// Максимум одновременно привязанных потоков.
    pub pin_capacity: usize,
    /// TTL привязки потока без новых решений.
    pub pin_ttl: Duration,
    /// Максимум одновременно хранимых состояний доменов.
    pub domain_capacity: usize,
    /// TTL состояния домена без решений и исходов.
    ///
    /// Он же — горизонт свежести оценки неактивного кандидата: более старое
    /// свидетельство сбрасывается и перепроверяется пробой.
    pub domain_ttl: Duration,
    /// Разрешает пассивный failover при выключенном auto_switch.
    ///
    /// Домен, чей breaker открылся серией handshake-отказов, переходит к
    /// следующему кандидату в порядке конфигурации вместо Direct. Оценки,
    /// min_samples, hysteresis и dwell не участвуют; switch budget и cooldown
    /// breaker'а остаются ограничителями. По умолчанию выключено.
    pub passive_failover: bool,
    /// Включает shadow-измерение would-switch.
    ///
    /// В P2 нет ключа конфигурации: измерение всегда включено и не меняет ни
    /// одного пакета. Поле существует, чтобы тесты и будущий P4 могли
    /// выключить расчёт.
    pub shadow: bool,
}

impl Default for SelectionPolicy {
    fn default() -> Self {
        Self {
            hysteresis: DEFAULT_HYSTERESIS,
            min_dwell: DEFAULT_MIN_DWELL,
            min_samples: MIN_SCORE_SAMPLES,
            max_switches_per_domain_per_hour: DEFAULT_MAX_SWITCHES_PER_HOUR,
            switch_window: DEFAULT_SWITCH_WINDOW,
            max_probes_per_domain_per_hour: DEFAULT_MAX_PROBES_PER_DOMAIN_PER_HOUR,
            breaker: BreakerConfig::default(),
            global_breaker: BreakerConfig {
                failures: DEFAULT_GLOBAL_BREAKER_FAILURES,
                ..BreakerConfig::default()
            },
            pin_capacity: DEFAULT_PIN_CAPACITY,
            pin_ttl: DEFAULT_PIN_TTL,
            domain_capacity: DEFAULT_DOMAIN_CAPACITY,
            domain_ttl: DEFAULT_DOMAIN_TTL,
            passive_failover: false,
            shadow: true,
        }
    }
}

#[derive(Clone, Debug)]
struct FlowPin {
    strategy: StrategyId,
    key: RuleKey,
    /// Поток исполняет пробу и должен получать Decision::Probe.
    probe: bool,
    /// Доменная проба и её breaker-токен, выданные именно этому потоку.
    domain_probe: Option<ProbeOwnership>,
    /// Дедлайн глобальной half-open пробы, выданной именно этому потоку.
    global_probe: Option<Duration>,
    last_seen: Duration,
}

/// Идентичность shadow-проекции, как она публикуется в status.
fn projection(
    would: &Option<WouldSwitch>,
) -> Option<(StrategyId, WouldSwitchReason, &'static str, u32)> {
    would.as_ref().map(|would| {
        (
            would.candidate.clone(),
            would.reason,
            would.evidence,
            would.budget_remaining,
        )
    })
}

/// Максимум адресов с IP-вердиктами в состоянии селектора.
const IP_VERDICT_TABLE_CAPACITY: usize = 4_096;

/// Селектор стратегий для набора доменов.
///
/// Глобальный breaker считает отказы в скользящем окне; успех очищает окно,
/// поэтому срабатывает серия, а не разрозненные сбои. Отказы доменных проб
/// исключены из глобального счёта, а отказ глобальной пробы — нет. При
/// диффузной деградации все домены, включая здоровые, получают Direct.
///
/// # !Send
///
/// Селектор не является `Send` даже без приёмника метрик: поле хранит
/// `Option<Arc<dyn MetricsDebug>>`, а порт намеренно без `Send`/`Sync` (R3),
/// чтобы Rc-based `FakeMetrics` и существующие конструкторы оставались
/// рабочими. Многопоточная композиция потребует отдельного `Send + Sync`
/// порта; в этом проходе API не расширяется.
#[derive(Debug)]
pub struct Selector {
    policy: SelectionPolicy,
    /// IP-вердикты, которые глушат смену на адресе.
    ///
    /// Живут не дольше окна вердиктов: TcpFailing и Intercepted — состояние
    /// скользящего окна, а не защёлка.
    ip_states: BTreeMap<Ipv4Addr, IpVerdictState>,
    /// Когда IP-карта последний раз чистилась.
    last_ip_prune: Option<Duration>,
    global: Breaker,
    domains: BTreeMap<RuleKey, DomainState>,
    pins: HashMap<FlowKey, FlowPin>,
    /// Последний наблюдённый момент: решение или handshake-исход.
    ///
    /// Нужен для TTL-проверки при чтении pinned_strategy: read-API не получает
    /// now параметром и не должен возвращать истёкшую привязку. Исходы
    /// двигают его только вперёд (max), потому что их время приходит из того же
    /// монотонного clock и не может «вернуть» статус карантина назад.
    last_now: Duration,
    /// Необязательный приёмник strategy.switches.
    ///
    /// Порт без Send/Sync (R3): production LocalMetrics потокобезопасен, а
    /// существующие Rc-based FakeMetrics и конструкторы остаются рабочими.
    metrics: Option<Arc<dyn MetricsDebug>>,
    /// Версия наблюдаемого снимка выбора.
    ///
    /// Растёт при изменении активной стратегии, состава доменов, карантина,
    /// бюджета или вердикта пробы.
    /// Контроллер публикует снимок в [SelectionRuntime] лишь тогда, когда
    /// generation разошлась с опубликованной, поэтому горячий путь не копирует
    /// все домены на каждом пакете.
    status_generation: u64,
    /// Ближайшее time-derived изменение status по всем доменам.
    ///
    /// Хранится, чтобы решения и исходы проверяли наступление cooldown/probe
    /// window O(1), а не обходили все домены на каждом событии.
    next_status_event: Option<Duration>,
    /// План-широкие отказы стратегий по разным достижимым хостам.
    plan_wide_failures: BTreeMap<StrategyId, BTreeSet<RuleKey>>,
}

impl Selector {
    /// Создаёт селектор с заданной политикой и без приёмника метрик.
    #[must_use]
    pub fn new(policy: SelectionPolicy) -> Self {
        Self::build(policy, None)
    }

    /// Создаёт селектор, публикующий strategy.switches.
    ///
    /// Opt-in путь: старые конструкторы не меняются, а вызывающий сам решает,
    /// нужен ли ему типизированный счётчик смен стратегии.
    #[must_use]
    pub fn with_metrics(policy: SelectionPolicy, metrics: Arc<dyn MetricsDebug>) -> Self {
        Self::build(policy, Some(metrics))
    }

    fn build(policy: SelectionPolicy, metrics: Option<Arc<dyn MetricsDebug>>) -> Self {
        let global = Breaker::new(policy.global_breaker);
        Self {
            policy,
            ip_states: BTreeMap::new(),
            last_ip_prune: None,
            global,
            domains: BTreeMap::new(),
            pins: HashMap::new(),
            last_now: Duration::ZERO,
            metrics,
            status_generation: 1,
            next_status_event: None,
            plan_wide_failures: BTreeMap::new(),
        }
    }

    /// Возвращает действующую политику.
    #[must_use]
    pub const fn policy(&self) -> &SelectionPolicy {
        &self.policy
    }

    /// Заменяет настройки выбора, сохраняя историю доменов и pins.
    ///
    /// Так применяется живая замена policy snapshot: уже привязанные потоки
    /// доигрывают свои решения, а новые решения используют новые пороги.
    /// Пороги глобального и доменных breaker'ов и switch budget обновляются
    /// на месте: state, записанные отказы и switches сохраняются, поэтому
    /// замена конфигурации не выдаёт деградировавший домен за здоровый.
    pub fn set_policy(&mut self, policy: SelectionPolicy) {
        self.policy = policy;
        self.global.set_config(policy.global_breaker);
        for state in self.domains.values_mut() {
            state.set_policy(policy);
        }
        self.bump_status_generation();
    }

    /// Запоминает IP-вердикты для гейта смены.
    ///
    /// Значение живёт окно вердиктов: TcpFailing и Intercepted не защёлкиваются,
    /// поэтому устаревшее наблюдение не глушит смену навсегда.
    pub fn note_ip_state(
        &mut self,
        ip: Ipv4Addr,
        tcp_failing: bool,
        intercepted: bool,
        now: Duration,
    ) {
        let blocked_after = tcp_failing || intercepted;
        // Сравнивается сохранённое состояние без окна: истёкшая запись уже
        // даёт false по окну, и переход true->expired иначе не детектировался.
        let blocked_before = self
            .ip_states
            .get(&ip)
            .is_some_and(|state| state.tcp_failing || state.intercepted);
        if !blocked_before && !blocked_after {
            return;
        }
        // Очистка не чаще раза в 10 секунд: retain по всей карте на каждом
        // решении рос бы с историей трафика.
        if self
            .last_ip_prune
            .is_none_or(|at| now.saturating_sub(at) >= Duration::from_secs(10))
        {
            self.ip_states
                .retain(|_, state| now.saturating_sub(state.observed_at) < DEFAULT_VERDICT_WINDOW);
            self.last_ip_prune = Some(now);
        }
        if blocked_after {
            if !self.ip_states.contains_key(&ip)
                && self.ip_states.len() >= IP_VERDICT_TABLE_CAPACITY
            {
                let victim = self
                    .ip_states
                    .iter()
                    .min_by_key(|(_, state)| state.observed_at)
                    .map(|(ip, _)| *ip);
                if let Some(ip) = victim {
                    self.ip_states.remove(&ip);
                }
            }
            self.ip_states.insert(
                ip,
                IpVerdictState {
                    tcp_failing,
                    intercepted,
                    observed_at: now,
                },
            );
        } else {
            self.ip_states.remove(&ip);
        }
        // Переход состояния адреса меняет shadow-проекцию и без решения:
        // pipeline может уйти в forward раньше, чем домен решится.
        if blocked_after != blocked_before {
            self.last_now = self.last_now.max(now);
            let changed = self.refresh_domains_on(ip, blocked_after, now);
            if changed {
                self.bump_status_generation();
            }
        } else {
            // Гейт не изменился, но observed_at сдвинулся: старое событие
            // истечения больше не актуально.
            self.next_status_event = self.compute_next_status_event();
        }
    }

    /// Возвращает true, когда на адресе действует IP-вердикт.
    #[must_use]
    pub fn ip_blocked(&self, ip: Ipv4Addr, now: Duration) -> bool {
        self.ip_state_blocked(ip, now)
    }

    /// Пересчитывает shadow-проекцию доменов, решавших на этом адресе.
    ///
    /// Возвращает true, если хотя бы одна проекция изменилась. Домены с
    /// другим last_ip не трогаются: переход адреса не влияет на их гейт.
    fn refresh_domains_on(&mut self, ip: Ipv4Addr, blocked: bool, now: Duration) -> bool {
        let policy = self.policy;
        let mut changed = false;
        for state in self.domains.values_mut() {
            if state.last_ip() != Some(ip) {
                continue;
            }
            let before = projection(&state.would_switch);
            state.refresh_would_switch(&policy, Some(ip), blocked, now);
            changed |= before != projection(&state.would_switch);
        }
        changed
    }

    /// Единый гейт IP-вердикта: окно и любой из двух флагов.
    fn ip_state_blocked(&self, ip: Ipv4Addr, now: Duration) -> bool {
        self.ip_states.get(&ip).is_some_and(|state| {
            now.saturating_sub(state.observed_at) < DEFAULT_VERDICT_WINDOW
                && (state.tcp_failing || state.intercepted)
        })
    }

    /// Возвращает версию наблюдаемого снимка выбора.
    #[must_use]
    pub const fn status_generation(&self) -> u64 {
        self.status_generation
    }

    fn bump_status_generation(&mut self) {
        self.status_generation = self.status_generation.wrapping_add(1);
        self.next_status_event = self.compute_next_status_event();
    }

    fn network_changed(&mut self) {
        self.domains.clear();
        self.pins.clear();
        self.ip_states.clear();
        self.last_ip_prune = None;
        self.plan_wide_failures.clear();
        self.global = Breaker::new(self.policy.global_breaker);
        self.bump_status_generation();
    }

    /// Возвращает маркер status-полей домена, не копируя остаток cooldown.
    fn status_marker(&self, key: &RuleKey, now: Duration) -> Option<StatusMarker> {
        let state = self.domains.get(key)?;
        Some(StatusMarker {
            probe_attempts: state.probe_attempts(now),
            probe_budget_remaining: state.probe_budget_remaining(now),
            last_probe_outcome: state.last_probe_outcome(),
            quarantined: state
                .quarantined(now)
                .into_iter()
                .map(|(strategy, remaining)| (strategy, remaining.as_secs()))
                .collect(),
            would_switch: state.would_switch.as_ref().map(|would| {
                (
                    would.candidate.clone(),
                    would.reason,
                    would.evidence,
                    would.budget_remaining,
                )
            }),
        })
    }

    /// Возвращает true, если наблюдаемые поля домена изменились.
    ///
    /// None в before означает, что домена не было: его создание уже подняло
    /// generation в ensure_domain, поэтому второй bump не нужен.
    fn status_changed(&self, key: &RuleKey, before: &Option<StatusMarker>) -> bool {
        before.is_some() && self.status_marker(key, self.last_now) != *before
    }

    /// Возвращает true, когда наступило запланированное time-derived событие.
    ///
    /// Расписание поддерживается в bump_status_generation и покрывает все
    /// домены сразу: cooldown deadline/секунда карантина и истечение записи
    /// бюджета проб. Проверка O(1), поэтому горячий путь не обходит домены.
    fn take_due_status_event(&self) -> bool {
        self.next_status_event
            .is_some_and(|deadline| self.last_now >= deadline)
    }

    /// Пересчитывает ближайшее time-derived status событие по всем доменам.
    /// Пересчитывает shadow-проекцию всех доменов по их последнему адресу.
    fn refresh_would_switches(&mut self, now: Duration) {
        let policy = self.policy;
        // Раздельные поля: ip_states читается, домены меняются.
        let states = &self.ip_states;
        for state in self.domains.values_mut() {
            let ip = state.last_ip();
            let blocked = ip.is_some_and(|ip| {
                states.get(&ip).is_some_and(|state| {
                    now.saturating_sub(state.observed_at) < DEFAULT_VERDICT_WINDOW
                        && (state.tcp_failing || state.intercepted)
                })
            });
            state.refresh_would_switch(&policy, ip, blocked, now);
        }
    }

    fn compute_next_status_event(&self) -> Option<Duration> {
        let domains = self
            .domains
            .values()
            .filter_map(|state| state.next_status_event(self.last_now));
        // Истечение IP-окна снимает гейт и меняет would-switch: это тоже
        // time-derived событие, иначе status держал бы stale проект до
        // следующего решения.
        let ips = self
            .ip_states
            .values()
            .filter(|state| state.tcp_failing || state.intercepted)
            .map(|state| state.observed_at.saturating_add(DEFAULT_VERDICT_WINDOW));
        domains.chain(ips).filter(|at| *at > self.last_now).min()
    }

    /// Возвращает снимок активных стратегий и причин смен.
    ///
    /// Значение строится только по запросу (status/doctor или смена активной
    /// стратегии), а не на каждом пакете. Домены отсортированы BTreeMap.
    #[must_use]
    pub fn selection_status(&self, auto_switch: bool) -> SelectionStatus {
        // Status reads time from the last decision. Selector does not own a
        // clock, and status is diagnostic: it must not invent time that the
        // packet thread has not observed. Quarantine remaining is therefore
        // relative to the last decision, and an expired Open window is already
        // filtered out by DomainState::quarantined.
        let now = self.last_now;
        SelectionStatus {
            auto_switch,
            now,
            domains: self
                .domains
                .iter()
                .map(|(key, state)| {
                    let (strategies, strategies_truncated) =
                        state.strategy_metrics(SELECTION_STATUS_MAX_STRATEGIES);
                    let last_ip = state.last_ip();
                    let ip_blocked = last_ip.is_some_and(|ip| self.ip_blocked(ip, now));
                    let switch_hold_reason = state.switch_hold_reason(
                        state.candidates(),
                        &self.policy,
                        last_ip,
                        ip_blocked,
                        now,
                    );
                    DomainSelection {
                        domain: key.display_domain(),
                        ipv4: key.as_ipv4(),
                        active_strategy: state.current().cloned(),
                        last_switch_reason: state.last_switch_reason(),
                        name_source: state.last_evidence().map(ClassificationEvidence::label),
                        switches: state.switches(),
                        probe_attempts: state.probe_attempts(now),
                        probe_budget_remaining: state.probe_budget_remaining(now),
                        quarantined: state.quarantined(now),
                        last_probe_outcome: state.last_probe_outcome(),
                        would_switch: state.would_switch.clone(),
                        switch_hold_reason,
                        switch_budget_remaining: state.switch_budget().remaining(now),
                        dwell_remaining_secs: state.dwell_remaining_secs(&self.policy, now),
                        success_guard_active: state.success_guard_active(now),
                        sweep_backoff_remaining_secs: state
                            .sweep_backoff_remaining(now)
                            .map_or(0, |d| d.as_secs()),
                        strategies,
                        strategies_truncated,
                        traffic: DomainTraffic::default(),
                        traffic_losses: BTreeMap::new(),
                    }
                })
                .collect(),
            traffic_losses: BTreeMap::new(),
        }
    }

    /// Возвращает глобальный breaker.
    #[must_use]
    pub const fn global_breaker(&self) -> &Breaker {
        &self.global
    }

    /// Возвращает состояние домена, если домен уже встречался.
    #[must_use]
    pub fn domain_state(&self, domain: &DomainName) -> Option<&DomainState> {
        self.rule_state(&RuleKey::domain(domain.clone()))
    }

    /// Возвращает состояние по полному ключу правила.
    #[must_use]
    pub fn rule_state(&self, key: &RuleKey) -> Option<&DomainState> {
        self.domains.get(key)
    }

    /// Обходит существующие домены и отдаёт наблюдения ранга.
    ///
    /// Read-only: домены не создаются и не меняются. Порядок детерминирован
    /// BTreeMap доменов и стратегий внутри каждого домена.
    #[must_use]
    pub fn rank_observations(&self) -> Vec<RankObservation> {
        let mut observations = Vec::new();
        for (key, state) in &self.domains {
            state.rank_observations(key, &mut observations);
        }
        observations
    }

    /// Заполняет ранг существующего домена.
    ///
    /// Не трогает breaker, бюджет, текущую стратегию и баны вердиктов:
    /// сохранённый ранг — приоритет, а не вердикт. Возвращает true только
    /// когда пустая оценка кандидата была заполнена.
    pub fn seed_prior(
        &mut self,
        key: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        prior: RankPrior,
        now: Duration,
    ) -> bool {
        let Some(state) = self.domains.get_mut(key) else {
            return false;
        };
        let seeded = state.seed_prior(ip, strategy, prior, now);
        if seeded {
            self.last_now = self.last_now.max(now);
            self.bump_status_generation();
        }
        seeded
    }

    /// Возвращает привязанную стратегию потока, пока handshake не завершён.
    ///
    /// Привязка проверяется по TTL на чтение: истёкший pin не возвращается,
    /// даже если карта ещё не дошла до ёмкости и физически не очищена. TTL
    /// отсчитывается от `last_now` — времени последнего решения: read-API не
    /// получает `now`, поэтому абсолютную свежесть здесь гарантировать нельзя.
    #[must_use]
    pub fn pinned_strategy(&self, flow: &FlowKey) -> Option<&StrategyId> {
        self.pins
            .get(flow)
            .filter(|pin| self.last_now.saturating_sub(pin.last_seen) < self.policy.pin_ttl)
            .map(|pin| &pin.strategy)
    }

    /// Возвращает владение пробами для привязанного потока.
    ///
    /// Конкретный токен доменной пробы и признак глобальной пробы фиксируются
    /// pipeline-ом при создании handshake: исход может прийти после истечения
    /// pin, и тогда потеря владения не должна превращать доменную пробу в
    /// глобальную деградацию или снимать более новую пробу.
    #[must_use]
    pub fn pin_probe_ownership(&self, flow: &FlowKey) -> Option<FlowProbeOwnership> {
        self.pins.get(flow).map(|pin| FlowProbeOwnership {
            domain_probe: pin.domain_probe.map(ProbeOwnership::token),
            global_probe: pin.global_probe.is_some(),
        })
    }

    /// Удаляет состояние доменов, истёкших по TTL, и освобождает место под cap.
    ///
    /// Вызывается только при создании нового домена: горячий путь решения не
    /// платит за O(n) проход. cap — жёсткий предел памяти, поэтому при
    /// переполнении вытесняется самая старая запись даже живая: история домена
    /// восстанавливается наблюдениями, а не хранится вечно.
    fn prune_domains(&mut self, now: Duration) {
        let ttl = self.policy.domain_ttl;
        let expired: Vec<RuleKey> = self
            .domains
            .iter()
            .filter(|(_, state)| now.saturating_sub(state.last_seen()) >= ttl)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.evict_domain(&key);
        }

        let capacity = self.policy.domain_capacity.max(1);
        while self.domains.len() >= capacity {
            let Some(oldest) = self
                .domains
                .iter()
                .min_by_key(|(_, state)| state.last_seen())
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.evict_domain(&oldest);
        }
    }

    /// Удаляет домен вместе с его pin'ами.
    ///
    /// Пин без домена применял бы стратегию, не видя её breaker, поэтому
    /// вытеснение домена освобождает и связанные привязки (включая пробы).
    fn evict_domain(&mut self, key: &RuleKey) {
        let flows: Vec<FlowKey> = self
            .pins
            .iter()
            .filter(|(_, pin)| &pin.key == key)
            .map(|(flow, _)| *flow)
            .collect();
        for flow in flows {
            self.release_pin(&flow);
        }
        self.domains.remove(key);
    }

    /// Приводит состояния доменов в соответствие с новым набором кандидатов.
    ///
    /// Домен без кандидатов удаляется вместе с pins и историей: держать его
    /// active стратегию, которую config apply больше не разрешает, нельзя.
    /// Оставшиеся домены проходят обычный ensure_candidates, который чинит
    /// исчезнувшую активную стратегию и сбрасывает устаревшую причину смены.
    /// Вызывается только на config apply, не на горячем пути решения.
    pub fn reconcile_candidates(
        &mut self,
        candidates: &BTreeMap<DomainName, Vec<StrategyId>>,
        now: Duration,
    ) {
        let rules = RuleCandidates::from_exact(candidates.clone());
        self.reconcile_rules(&rules, now);
    }

    /// Приводит состояния доменов в соответствие с полным набором правил.
    ///
    /// Отличие от [Self::reconcile_candidates] только в источнике кандидатов:
    /// суффиксное правило сохраняет состояние своего домена, а
    /// [`RuleKey::Ipv4`] сверяется с CIDR-индексом и никогда с доменным.
    pub fn reconcile_rules(&mut self, rules: &RuleCandidates, now: Duration) {
        let removed: Vec<RuleKey> = self
            .domains
            .keys()
            .filter(|key| {
                rules
                    .candidates_for_rule_key(key)
                    .is_none_or(|strategies| strategies.is_empty())
            })
            .cloned()
            .collect();
        let removed_any = !removed.is_empty();
        for key in removed {
            self.evict_domain(&key);
        }

        // Repair only domains that already exist. A configured domain with no
        // traffic yet is created lazily by its first decision, so a large config
        // apply cannot evict active domains through domain_capacity.
        let existing: Vec<(RuleKey, Vec<StrategyId>)> = self
            .domains
            .keys()
            .filter_map(|key| {
                rules
                    .candidates_for_rule_key(key)
                    .filter(|strategies| !strategies.is_empty())
                    .map(|strategies| (key.clone(), strategies.to_vec()))
            })
            .collect();
        let mut repaired_any = false;
        for (key, strategies) in existing {
            let Some(state) = self.domains.get_mut(&key) else {
                continue;
            };
            state.touch(now);
            let before = state.current().cloned();
            let before_shadow = state.would_switch.clone();
            state.ensure_candidates(&strategies, now);
            repaired_any |=
                before != state.current().cloned() || before_shadow != state.would_switch;
        }

        if removed_any || repaired_any {
            self.bump_status_generation();
        }
    }

    /// Возвращает состояние домена, создавая его при необходимости.
    ///
    /// Создание не расходует бюджет: первый кандидат становится исходной
    /// стратегией домена.
    pub fn ensure_domain(
        &mut self,
        domain: &DomainName,
        candidates: &[StrategyId],
        now: Duration,
    ) -> &mut DomainState {
        self.ensure_key(RuleKey::domain(domain.clone()), candidates, now)
    }

    /// Возвращает состояние по ключу правила, создавая его при необходимости.
    pub fn ensure_key(
        &mut self,
        key: RuleKey,
        candidates: &[StrategyId],
        now: Duration,
    ) -> &mut DomainState {
        let policy = self.policy;
        let created = !self.domains.contains_key(&key);
        if created {
            self.prune_domains(now);
            self.bump_status_generation();
        }
        let repaired = {
            let state = self
                .domains
                .entry(key.clone())
                .or_insert_with(|| DomainState::new(key.clone(), &[], policy, now));
            state.touch(now);
            let before = state.current().cloned();
            state.ensure_candidates(candidates, now);
            before != state.current().cloned()
        };
        if repaired {
            // Config apply may remove the active strategy from the candidate
            // list. The repair in ensure_candidates is not a switch, but the
            // published active strategy would otherwise stay stale until the
            // next adaptive switch.
            self.bump_status_generation();
        }
        self.domains
            .get_mut(&key)
            .expect("domain state exists after ensure_key")
    }

    /// Records the classification evidence observed for an existing rule key.
    ///
    /// Returns `true` when the stored evidence changed and bumps the status
    /// generation so the published snapshot refreshes.
    pub fn note_evidence(&mut self, key: &RuleKey, evidence: ClassificationEvidence) -> bool {
        let Some(state) = self.domains.get_mut(key) else {
            return false;
        };
        if state.note_evidence(evidence) {
            self.bump_status_generation();
            return true;
        }
        false
    }

    /// Принимает решение по пакету потока.
    ///
    /// Поток привязывается к выбранной стратегии до complete_handshake.
    /// Отсутствие кандидатов даёт Direct без создания состояния домена.
    /// Доменный breaker не блокирует альтернативы: при отказе текущей стратегии
    /// выбирается другая, а не безусловный Direct. Глобальный breaker блокирует
    /// всех и не выдаёт доменных проб, пока его half-open проба в полёте:
    /// single-flight проверяется до выбора доменной стратегии, чтобы не
    /// зарезервировать пробу, которая всё равно станет Direct, и не получить
    /// позже ложный timeout-отказ.
    ///
    /// Уже привязанный поток не участвует в half-open: повторный или
    /// ретранслированный пакет продолжает ту же стратегию, не расходуя новую
    /// пробу. HalfOpen сам по себе не переводит такой поток в Direct; это
    /// делает только открытый breaker. Замена кандидатов на лету не снимает
    /// существующую привязку: активный поток доигрывает её до
    /// complete_handshake или истечения pin TTL, а новые потоки видят новый
    /// набор кандидатов.
    ///
    /// После решения публикуется прирост strategy.switches: смена текущей
    /// стратегии считается один раз, а повторное применение текущей — нет.
    pub fn decide(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        candidates: &[StrategyId],
        now: Duration,
    ) -> Decision {
        self.decide_adaptive(flow, domain, candidates, now, true)
    }

    /// Принимает решение с явным режимом адаптации.
    ///
    /// adaptive=false keeps the explicitly selected current strategy and never
    /// promotes a candidate from historical scores. A blocked or half-open
    /// breaker still yields Direct: the safety cutoff is not an adaptive switch.
    /// [Self::decide] keeps the adaptive behaviour for direct users and tests;
    /// SelectorController passes the live admin gate here.
    pub fn decide_adaptive(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        candidates: &[StrategyId],
        now: Duration,
        adaptive: bool,
    ) -> Decision {
        self.decide_key_adaptive(
            flow,
            &RuleKey::domain(domain.clone()),
            candidates,
            now,
            adaptive,
        )
    }

    /// Принимает решение для полного ключа правила.
    ///
    /// Domain-ключ приходит из SNI/Host, IPv4-ключ — из CIDR-правила. Вариант
    /// ключа участвует в идентичности состояния, поэтому одноимённый домен и
    /// адрес не делят оценки, breaker'ы и текущую стратегию.
    pub fn decide_key_adaptive(
        &mut self,
        flow: &FlowKey,
        key: &RuleKey,
        candidates: &[StrategyId],
        now: Duration,
        adaptive: bool,
    ) -> Decision {
        let before = self.switch_count(key);
        // Snapshot the previous observed time before decide_flow advances
        // last_now. Otherwise a cooldown that expired between two decisions is
        // filtered out by both markers and the published status freezes.
        let before_status = self.status_marker(key, self.last_now);
        let decision = self.decide_flow(flow, key, candidates, now, adaptive);
        // A new key is bumped by ensure_key. A decision for an unknown key
        // without candidates returns Direct before any state exists, so it must
        // not publish a snapshot on every handshake. Probe reservations and
        // quarantine transitions are status-visible too, not only switches.
        let due = self.take_due_status_event();
        if due {
            // Истёкший бан должен исчезнуть из status, не дожидаясь нового
            // handshake. Обход доменов редкий: раз в секунду, не на пакет.
            self.refresh_would_switches(now);
        }
        let status_changed = due || self.status_changed(key, &before_status);
        if self.switch_count(key) != before || status_changed {
            self.bump_status_generation();
        }
        self.publish_switches(key, before);
        decision
    }

    /// Возвращает активную не-карантинную стратегию для ключа без изменения состояния.
    #[must_use]
    pub fn peek_active_strategy(
        &self,
        key: &RuleKey,
        candidates: &[StrategyId],
        now: Duration,
    ) -> Option<StrategyId> {
        let state = self.domains.get(key);
        let is_quarantined = |id: &StrategyId| {
            state.is_some_and(|s| s.quarantined(now).iter().any(|(q, _)| q == id))
        };
        if let Some(current) = state.and_then(DomainState::current) {
            if candidates.contains(current) && !is_quarantined(current) {
                return Some(current.clone());
            }
        }
        candidates.iter().find(|id| !is_quarantined(id)).cloned()
    }

    /// Решение без публикации метрики: публичный decide считает дельту один раз.
    fn decide_flow(
        &mut self,
        flow: &FlowKey,
        key: &RuleKey,
        candidates: &[StrategyId],
        now: Duration,
        adaptive: bool,
    ) -> Decision {
        self.last_now = self.last_now.max(now);

        if self
            .pins
            .get(flow)
            .is_some_and(|pin| now.saturating_sub(pin.last_seen) >= self.policy.pin_ttl)
        {
            // TTL истёк: привязка снимается на чтение, без приговора пробе.
            self.release_pin(flow);
        }

        if let Some(pin) = self.pins.get_mut(flow) {
            pin.last_seen = now;
            // Pinned-поток — тоже активность домена: иначе живой поток не
            // обновлял бы TTL и домен мог быть вытеснен вместе с breaker.
            if let Some(state) = self.domains.get_mut(key) {
                state.touch(now);
            }
            let domain_blocked = self
                .domains
                .get(key)
                .is_some_and(|state| state.strategy_blocked(&pin.strategy, now));
            let strategy = pin.strategy.clone();
            let probe = pin.probe;
            return if domain_blocked || self.global.state().blocks(now) {
                Decision::Direct
            } else if probe {
                Decision::Probe(strategy)
            } else {
                Decision::Apply(strategy)
            };
        }

        self.global.refresh(now);
        if !self.global.ready(now) {
            return Decision::Direct;
        }

        self.prune_pins(now);
        if self.pins.len() >= self.policy.pin_capacity {
            return Decision::Direct;
        }

        if candidates.is_empty() {
            // Никаких кандидатов — никакого состояния: иначе каждый случайный
            // домен оставлял бы запись в карте навсегда.
            return Decision::Direct;
        }

        let policy = self.policy;
        // IP-вердикт действует на адрес, а не на домен: если TCP до него не
        // поднимается или сертификат перехватывают, failover не поможет.
        let ip_blocked = match flow.dst_ip {
            std::net::IpAddr::V4(ip) => self.ip_blocked(ip, now),
            std::net::IpAddr::V6(_) => false,
        };
        let unpenalized: Vec<StrategyId> = candidates
            .iter()
            .filter(|strategy| !self.is_plan_wide_penalized(strategy))
            .cloned()
            .collect();
        let has_penalty_override = !unpenalized.is_empty() && unpenalized.len() < candidates.len();
        let (decision, domain_probe) = {
            let state = self.ensure_key(key.clone(), candidates, now);
            let ip = match flow.dst_ip {
                std::net::IpAddr::V4(ip) => Some(ip),
                std::net::IpAddr::V6(_) => None,
            };
            state.set_last_ip(ip);
            let raw_decision = if adaptive {
                state.choose_decision(candidates, &policy, now)
            } else {
                state.stable_decision(candidates, &policy, ip, ip_blocked, now)
            };
            // Если текущее решение попало в стратегию под план-широким штрафом,
            // переключаем выбор на не-оштрафованного Closed-кандидата без
            // урезания `state.candidates` и без утечки выданной пробы.
            let decision = if has_penalty_override {
                let chosen_penalized = match &raw_decision {
                    Decision::Apply(strategy) | Decision::Probe(strategy) => {
                        !unpenalized.contains(strategy)
                    }
                    Decision::Direct | Decision::Quarantine(_) => false,
                };
                if chosen_penalized {
                    if let Some(alt) = unpenalized.iter().find(|candidate| {
                        !state.strategy_blocked(candidate, now)
                            && state
                                .breaker(candidate)
                                .is_none_or(|breaker| breaker.state() == CircuitBreaker::Closed)
                    }) {
                        if let Decision::Probe(penalized) = &raw_decision {
                            if let Some(ownership) = state.probe_ownership(penalized) {
                                state.cancel_probe(penalized, ownership);
                            }
                        }
                        Decision::Apply(alt.clone())
                    } else {
                        raw_decision
                    }
                } else {
                    raw_decision
                }
            } else {
                raw_decision
            };
            // Shadow-измерение идёт после настоящего решения и не меняет его:
            // would-switch описывает только failover из-за вердикта/breaker'а.
            let would_switch = state.would_switch(candidates, &policy, ip, ip_blocked, now);
            state.would_switch = would_switch;
            let ownership = match &decision {
                Decision::Probe(strategy) => state.probe_ownership(strategy),
                Decision::Apply(_) | Decision::Direct | Decision::Quarantine(_) => None,
            };
            (decision, ownership)
        };
        let probe_decision = matches!(decision, Decision::Probe(_));

        match decision {
            Decision::Direct => Decision::Direct,
            Decision::Apply(strategy) | Decision::Probe(strategy) => {
                if !self.global.permits(now) {
                    // Защита инварианта: ready() выше уже проверил single-flight
                    // глобальной пробы. Если он когда-нибудь нарушится, нельзя
                    // оставить зарезервированную доменную пробу без потока —
                    // иначе она истечёт и даст ложный отказ. Освобождаем только
                    // ту пробу, которой владеет это решение.
                    if let Some(ownership) = domain_probe {
                        self.cancel_domain_probe(key, &strategy, ownership);
                    }
                    return Decision::Direct;
                }
                let global_probe = if self.global.state() == CircuitBreaker::HalfOpen {
                    self.global.probe_deadline()
                } else {
                    None
                };
                let probe = probe_decision || domain_probe.is_some() || global_probe.is_some();
                self.pins.insert(
                    *flow,
                    FlowPin {
                        strategy: strategy.clone(),
                        key: key.clone(),
                        probe,
                        domain_probe,
                        global_probe,
                        last_seen: now,
                    },
                );
                if probe {
                    Decision::Probe(strategy)
                } else {
                    Decision::Apply(strategy)
                }
            }
            Decision::Quarantine(remaining) => Decision::Quarantine(remaining),
        }
    }

    /// Возвращает опубликованное число смен стратегии домена.
    fn switch_count(&self, key: &RuleKey) -> u64 {
        self.domains.get(key).map_or(0, DomainState::switches)
    }

    /// Публикует прирост strategy.switches ровно один раз за решение.
    ///
    /// Метрика читается после решения: домен мог быть создан, вытеснен и
    /// пересоздан, а кандидаты — заменены. Дельта считается по фактическому
    /// состоянию, а не по намерению, поэтому новая генерация домена публикует
    /// собственный счётчик целиком (см. switch_delta). Паника приёмника не
    /// разворачивает селектор.
    fn publish_switches(&self, key: &RuleKey, before: u64) {
        let Some(metrics) = &self.metrics else {
            return;
        };
        let after = self.domains.get(key).map_or(0, DomainState::switches);
        let delta = switch_delta(before, after);
        if delta == 0 {
            return;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            metrics.increment(STRATEGY_SWITCH_METRIC, delta);
        }));
    }

    /// Снимает привязку потока, освобождая её пробы без приговора.
    fn release_pin(&mut self, flow: &FlowKey) -> Option<FlowPin> {
        let pin = self.pins.remove(flow)?;
        if let Some(ownership) = pin.domain_probe {
            if let Some(state) = self.domains.get_mut(&pin.key) {
                state.cancel_probe(&pin.strategy, ownership);
            }
        }
        if let Some(deadline) = pin.global_probe {
            self.global.release_probe(deadline);
        }
        Some(pin)
    }

    fn cancel_domain_probe(
        &mut self,
        key: &RuleKey,
        strategy: &StrategyId,
        ownership: ProbeOwnership,
    ) {
        if let Some(state) = self.domains.get_mut(key) {
            state.cancel_probe(strategy, ownership);
        }
    }

    /// Удаляет истёкшие привязки при достижении ёмкости.
    ///
    /// Освобождение не выносит приговор пробе: молчание потока не является
    /// отказом, иначе истёкший pin превращался бы в timeout-провал.
    fn prune_pins(&mut self, now: Duration) {
        if self.pins.len() < self.policy.pin_capacity {
            return;
        }
        let ttl = self.policy.pin_ttl;
        let expired: Vec<FlowKey> = self
            .pins
            .iter()
            .filter(|(_, pin)| now.saturating_sub(pin.last_seen) >= ttl)
            .map(|(flow, _)| *flow)
            .collect();
        for flow in expired {
            self.release_pin(&flow);
        }
    }

    /// Снимает все pin-привязки после смены конфигурации.
    ///
    /// Пробы освобождаются без вердикта: смена конфигурации не доказывает отказ.
    pub fn clear_pins(&mut self) {
        let flows: Vec<FlowKey> = self.pins.keys().copied().collect();
        for flow in flows {
            self.release_pin(&flow);
        }
    }

    /// Снимает привязку потока после завершения handshake.
    ///
    /// Возвращает true, если привязка существовала. Явного исхода здесь нет:
    /// выданная проба освобождается, а не считается timeout-отказом. Исход
    /// сообщается отдельно через record_success/record_failure — так молчаливое
    /// завершение handshake не может закрыть или открыть breaker.
    pub fn complete_handshake(&mut self, flow: &FlowKey) -> bool {
        self.release_pin(flow).is_some()
    }

    /// Учитывает успешное завершение handshake.
    ///
    /// Успех может закрыть глобальный breaker, только если тот находится в
    /// HalfOpen: пока breaker открыт, запоздавшие успехи игнорируются.
    /// Feedback для неизвестного домена состояние не создаёт.
    pub fn record_success(
        &mut self,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.record_success_key(&RuleKey::domain(domain.clone()), strategy, latency, now);
    }

    /// Учитывает успех для полного ключа правила.
    fn record_success_key(
        &mut self,
        key: &RuleKey,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        // Обратная связь не создаёт состояние: стратегия применяется только
        // для известного ключа, поэтому feedback для неизвестного — шум/ошибка
        // вызывающего и не должен расти в карте состояний.
        let before_status = self.status_marker(key, self.last_now);
        self.last_now = self.last_now.max(now);
        let mut score_updated = false;
        if let Some(state) = self.domains.get_mut(key) {
            if state.score(strategy).is_some() {
                state.observe(strategy, AttemptOutcome::Success, latency, now);
                score_updated = true;
            }
            state.touch(now);
        }
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if score_updated || due || self.status_changed(key, &before_status) {
            self.bump_status_generation();
        }

        self.global.record_success(now);
    }

    /// Учитывает неуспешное завершение handshake, пришедшее без привязки.
    ///
    /// Такой отказ всегда считается глобальным: вызывающая сторона уже знает,
    /// что это реальный сбой, а не эксперимент селектора. Состояние домена
    /// здесь не создаётся: оценка возможна только для известного кандидата.
    pub fn record_failure(
        &mut self,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.record_failure_internal(
            &RuleKey::domain(domain.clone()),
            strategy,
            latency,
            now,
            true,
        );
    }

    /// Учитывает отказ конкретного потока.
    ///
    /// Отказ доменной пробы не считается глобальной деградацией: это плановый
    /// эксперимент над одной стратегией. Отказ глобальной half-open пробы —
    /// наоборот, немедленно снова открывает глобальный breaker, иначе
    /// подтверждённая деградация ждала бы истечения probe_timeout.
    pub fn record_failure_for_flow(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        let (domain_probe, global_probe) = self
            .pins
            .get(flow)
            .filter(|pin| pin.strategy == *strategy)
            .map_or((false, false), |pin| {
                (pin.domain_probe.is_some(), pin.global_probe.is_some())
            });
        let count_global = global_probe || !domain_probe;
        self.record_failure_internal(
            &RuleKey::domain(domain.clone()),
            strategy,
            latency,
            now,
            count_global,
        );
    }

    /// Учитывает исход вместе с токеном пробы, зафиксированным pipeline-ом.
    ///
    /// Доменный probe-исход проходит через observe_owned: истёкшая или более
    /// новая проба не меняет breaker и не снимается поздним исходом.
    pub(crate) fn record_outcome_owned(
        &mut self,
        key: &RuleKey,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        let before_status = self.status_marker(key, self.last_now);
        self.last_now = self.last_now.max(now);
        let mut score_updated = false;
        if let Some(state) = self.domains.get_mut(key) {
            if state.score(strategy).is_some() {
                score_updated = true;
                let attempt = if outcome.is_success() {
                    AttemptOutcome::Success
                } else {
                    AttemptOutcome::Failure
                };
                let probe_settled =
                    state.observe_owned(strategy, attempt, latency, now, ownership.domain_probe);
                if probe_settled {
                    // The explicit outcome is the probe verdict. Timeout is
                    // distinct from a reset/retransmit failure for status.
                    state.set_last_probe_outcome(match outcome {
                        HandshakeOutcome::Success => ProbeOutcome::Success,
                        HandshakeOutcome::Timeout => ProbeOutcome::Timeout,
                        HandshakeOutcome::Reset | HandshakeOutcome::Retransmit => {
                            ProbeOutcome::Failure
                        }
                    });
                }
            }
            state.touch(now);
        }
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if score_updated || due || self.status_changed(key, &before_status) {
            self.bump_status_generation();
        }

        if outcome.is_success() {
            self.global.record_success(now);
        } else if ownership.global_probe || ownership.domain_probe.is_none() {
            self.global.record_failure(now);
        }
    }

    /// Учитывает handshake-исход только как сигнал breaker'а домена.
    ///
    /// Пассивный failover работает при выключенном auto_switch и не является
    /// адаптацией: он не пополняет StrategyScore (attempts, EWMA, Wilson) и не
    /// кормит глобальный breaker. Глобальная деградация остаётся сигналом
    /// адаптивного пути и проб; иначе 12 отказов одного домена закрывали бы
    /// все домены в direct ровно во время массовых handshake-сбоев. Обновляется
    /// только breaker известного кандидата. Generation растёт лишь когда
    /// состояние breaker'а реально изменилось: отказ ниже порога не
    /// пересобирает снимок доменов.
    pub(crate) fn record_breaker_outcome(
        &mut self,
        key: &RuleKey,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        now: Duration,
    ) {
        let before_status = self.status_marker(key, self.last_now);
        self.last_now = self.last_now.max(now);
        let attempt = if outcome.is_success() {
            AttemptOutcome::Success
        } else {
            AttemptOutcome::Failure
        };
        let updated = self
            .domains
            .get_mut(key)
            .is_some_and(|state| state.observe_breaker_only(strategy, attempt, now));
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if updated || due || self.status_changed(key, &before_status) {
            self.bump_status_generation();
        }
    }

    /// Запоминает негативный вердикт стратегии для shadow-выбора.
    ///
    /// Обновляется только существующий домен: вердикт для правила без
    /// состояния не создаёт домен в обход capacity и TTL. Generation растёт
    /// только когда наблюдаемый would-switch действительно изменился.
    pub fn note_verdict_ban(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        kind: Verdict,
        until: Duration,
        now: Duration,
    ) {
        let before_status = self.status_marker(rule, self.last_now);
        self.last_now = self.last_now.max(now);
        let policy = self.policy;
        let ip_blocked = self.ip_blocked(ip, now);
        let Some(state) = self.domains.get_mut(rule) else {
            return;
        };
        state.note_verdict_ban(ip, strategy, verdict_label(kind), until, now);
        state.refresh_would_switch(&policy, Some(ip), ip_blocked, now);
        state.touch(now);
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if due || self.status_changed(rule, &before_status) {
            self.bump_status_generation();
        }
    }

    /// Обрабатывает DPI-редирект HTTP `302`/`307`, баня стратегию на адресе `(rule, ip)`.
    ///
    /// Обновляется только существующий домен, аналогично [`Self::note_verdict_ban`].
    pub fn note_dpi_redirect(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        redirect: &DpiRedirect,
        until: Duration,
        now: Duration,
    ) {
        let before_status = self.status_marker(rule, self.last_now);
        self.last_now = self.last_now.max(now);
        let policy = self.policy;
        let ip_blocked = self.ip_blocked(ip, now);
        let Some(state) = self.domains.get_mut(rule) else {
            return;
        };
        state.note_verdict_ban(ip, strategy, redirect.label(), until, now);
        state.refresh_would_switch(&policy, Some(ip), ip_blocked, now);
        state.touch(now);
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if due || self.status_changed(rule, &before_status) {
            self.bump_status_generation();
        }
    }

    /// Регистрирует отказ стратегии на достижимом хосте и проверяет план-широкий штраф.
    ///
    /// Если IP заблокирован (`tcp_failing` или `intercepted`), отказ игнорируется.
    /// Возвращает `true`, когда набралось не менее [`PLAN_WIDE_HOST_THRESHOLD`]
    /// разных достижимых хостов.
    pub fn note_reachable_host_failure(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        now: Duration,
    ) -> bool {
        self.last_now = self.last_now.max(now);
        if self.ip_blocked(ip, now) {
            return self.is_plan_wide_penalized(strategy);
        }
        let hosts = self.plan_wide_failures.entry(strategy.clone()).or_default();
        hosts.insert(rule.clone());
        hosts.len() >= PLAN_WIDE_HOST_THRESHOLD
    }

    /// Возвращает `true`, если на стратегию наложен план-широкий штраф.
    #[must_use]
    pub fn is_plan_wide_penalized(&self, strategy: &StrategyId) -> bool {
        self.plan_wide_failures
            .get(strategy)
            .is_some_and(|hosts| hosts.len() >= PLAN_WIDE_HOST_THRESHOLD)
    }

    /// Снимает план-широкий штраф стратегии.
    pub fn clear_plan_wide_penalty(&mut self, strategy: &StrategyId) {
        self.plan_wide_failures.remove(strategy);
    }

    /// Пытается выполнить `auto_upgrade` для домена; строго требует `auto_switch == true`.
    pub fn try_auto_upgrade(
        &mut self,
        rule: &RuleKey,
        auto_switch: bool,
        now: Duration,
    ) -> Option<StrategyId> {
        if !auto_switch {
            return None;
        }
        let before_status = self.status_marker(rule, self.last_now);
        self.last_now = self.last_now.max(now);
        let policy = self.policy;
        let last_ip = self.domains.get(rule).and_then(DomainState::last_ip);
        let ip_blocked = last_ip.is_some_and(|ip| self.ip_blocked(ip, now));
        let upgraded = {
            let state = self.domains.get_mut(rule)?;
            let candidates = state.candidates().to_vec();
            let upgraded = state.maybe_auto_upgrade(&candidates, auto_switch, now);
            if upgraded.is_some() {
                state.refresh_would_switch(&policy, last_ip, ip_blocked, now);
            }
            upgraded
        };
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if upgraded.is_some() || due || self.status_changed(rule, &before_status) {
            self.bump_status_generation();
        }
        upgraded
    }

    /// Обрабатывает `own_collapse` goodput для домена, обновляя `would_switch` и статус.
    pub fn handle_goodput_collapse(
        &mut self,
        rule: &RuleKey,
        current_bps: u64,
        now: Duration,
    ) -> Option<StrategyId> {
        let before_status = self.status_marker(rule, self.last_now);
        self.last_now = self.last_now.max(now);
        let policy = self.policy;
        let last_ip = self.domains.get(rule).and_then(DomainState::last_ip);
        let ip_blocked = last_ip.is_some_and(|ip| self.ip_blocked(ip, now));
        let switched = {
            let state = self.domains.get_mut(rule)?;
            let candidates = state.candidates().to_vec();
            let switched = state.handle_goodput_collapse(&candidates, current_bps, now);
            if switched.is_some() {
                state.refresh_would_switch(&policy, last_ip, ip_blocked, now);
            }
            switched
        };
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if switched.is_some() || due || self.status_changed(rule, &before_status) {
            self.bump_status_generation();
        }
        switched
    }

    fn record_failure_internal(
        &mut self,
        key: &RuleKey,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
        count_global: bool,
    ) {
        let before_status = self.status_marker(key, self.last_now);
        self.last_now = self.last_now.max(now);
        let mut score_updated = false;
        if let Some(state) = self.domains.get_mut(key) {
            if state.score(strategy).is_some() {
                let _ = state.observe(strategy, AttemptOutcome::Failure, latency, now);
                score_updated = true;
            }
            state.touch(now);
        }
        let due = self.take_due_status_event();
        if due {
            self.refresh_would_switches(self.last_now);
        }
        if score_updated || due || self.status_changed(key, &before_status) {
            self.bump_status_generation();
        }

        if count_global {
            self.global.record_failure(now);
        }
    }
}

/// Машинная метка вердикта для status и evidence would-switch.
const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Healthy => "healthy",
        Verdict::TlsFailing => "tls_failing",
        Verdict::InjectedReset => "injected_reset",
        Verdict::Throttled => "throttled",
        Verdict::Intercepted => "intercepted",
        Verdict::DpiRedirect => DPI_REDIRECT_LABEL,
    }
}

/// Возвращает прирост strategy.switches между двумя чтениями счётчика домена.
///
/// Обычно after >= before и публикуется разница. Если after < before, состояние
/// домена было вытеснено (TTL или capacity) и пересоздано внутри одного
/// решения: счётчик новой генерации начинается с нуля, поэтому публикуется он
/// целиком. Saturating-ноль в этом случае потерял бы первую смену нового
/// состояния. Ветка защитная: сегодняшний `decide` вытесняет только
/// отсутствующий домен, но helper не даёт будущей эвикции молча потерять
/// дельту.
fn switch_delta(before: u64, after: u64) -> u64 {
    if after >= before {
        after - before
    } else {
        after
    }
}

/// Adapter, который подключает Selector к Controller pipeline.
///
/// # !Send
///
/// Тот же предел, что у [`Selector`]: `Mutex<Selector>` не становится `Send`
/// из-за порта метрик без `Send`/`Sync`. Перемещение adapter между потоками
/// требует отдельного `Send + Sync` порта и не добавляется этим проходом.
#[derive(Debug)]
pub struct SelectorController {
    selector: Mutex<Selector>,
    candidates: Mutex<RuleCandidates>,
    last_now: Mutex<Option<Duration>>,
    /// Когда последний раз публиковался снимок ранга.
    rank_publish_at: Mutex<Option<Duration>>,
    /// Потоки, принявшие решение под активным `TestOverride`.
    ///
    /// Защищает от записи исходов калибровки в `DomainState`, `global` breaker
    /// и `LearnedState`, даже если override сброшен до завершения handshake.
    override_flows: Mutex<HashMap<FlowKey, Duration>>,
    runtime: Arc<SelectionRuntime>,
}

/// Как часто packet thread публикует снимок ранга для writer'а.
///
/// Иначе ранг обновлялся бы только при изменении status и writer сохранял бы
/// давно устаревший снимок, теряя свидетельства при падении.
const RANK_PUBLISH_INTERVAL: Duration = Duration::from_secs(30);

impl SelectorController {
    /// Создаёт adapter с точным сопоставлением домен и кандидатов.
    ///
    /// Автоматическая запись исходов выключена до явного
    /// [SelectorController::set_auto_switch]; конструктор сохраняет прежнее
    /// безопасное поведение для тестов и старых композиций.
    #[must_use]
    pub fn new(policy: SelectionPolicy, candidates: BTreeMap<DomainName, Vec<StrategyId>>) -> Self {
        Self::build(
            policy,
            RuleCandidates::from_exact(candidates),
            None,
            Arc::new(SelectionRuntime::new()),
        )
    }

    /// Создаёт adapter с полным набором exact/suffix/IPv4 правил.
    ///
    /// Compatibility-конструкторы выше принимают только exact-карту; этот
    /// вариант нужен production-композиции, где suffix и CIDR правила уже
    /// скомпилированы в [RuleCandidates].
    #[must_use]
    pub fn with_rules(policy: SelectionPolicy, rules: RuleCandidates) -> Self {
        Self::build(policy, rules, None, Arc::new(SelectionRuntime::new()))
    }

    /// Создаёт adapter, который публикует strategy.switches из селектора.
    ///
    /// Opt-in путь нужен production-композиции: конструктор по умолчанию
    /// остаётся без приёмника метрик.
    #[must_use]
    pub fn with_metrics(
        policy: SelectionPolicy,
        candidates: BTreeMap<DomainName, Vec<StrategyId>>,
        metrics: Arc<dyn MetricsDebug>,
    ) -> Self {
        Self::build(
            policy,
            RuleCandidates::from_exact(candidates),
            Some(metrics),
            Arc::new(SelectionRuntime::new()),
        )
    }

    /// Создаёт adapter с общим runtime для status/doctor и admin-переключателя.
    ///
    /// Runtime — единственная точка, через которую control plane видит
    /// активные стратегии и включает auto_switch. Сам селектор остаётся в
    /// packet thread и по-прежнему не является Send.
    #[must_use]
    pub fn with_runtime(
        policy: SelectionPolicy,
        candidates: BTreeMap<DomainName, Vec<StrategyId>>,
        runtime: Arc<SelectionRuntime>,
    ) -> Self {
        Self::build(
            policy,
            RuleCandidates::from_exact(candidates),
            None,
            runtime,
        )
    }

    /// Создаёт adapter с метриками и общим runtime.
    #[must_use]
    pub fn with_metrics_and_runtime(
        policy: SelectionPolicy,
        candidates: BTreeMap<DomainName, Vec<StrategyId>>,
        metrics: Arc<dyn MetricsDebug>,
        runtime: Arc<SelectionRuntime>,
    ) -> Self {
        Self::build(
            policy,
            RuleCandidates::from_exact(candidates),
            Some(metrics),
            runtime,
        )
    }

    /// Создаёт production-adapter с полным набором правил, метриками и общим
    /// runtime.
    ///
    /// Единственный конструктор, который получает suffix и IPv4 CIDR правила,
    /// уже скомпилированные в [RuleCandidates].
    #[must_use]
    pub fn with_metrics_and_runtime_rules(
        policy: SelectionPolicy,
        rules: RuleCandidates,
        metrics: Arc<dyn MetricsDebug>,
        runtime: Arc<SelectionRuntime>,
    ) -> Self {
        Self::build(policy, rules, Some(metrics), runtime)
    }

    fn build(
        policy: SelectionPolicy,
        candidates: RuleCandidates,
        metrics: Option<Arc<dyn MetricsDebug>>,
        runtime: Arc<SelectionRuntime>,
    ) -> Self {
        let selector = match metrics {
            Some(metrics) => Selector::with_metrics(policy, metrics),
            None => Selector::new(policy),
        };
        Self {
            selector: Mutex::new(selector),
            candidates: Mutex::new(candidates),
            last_now: Mutex::new(None),
            rank_publish_at: Mutex::new(None),
            override_flows: Mutex::new(HashMap::new()),
            runtime,
        }
    }

    /// Обрабатывает DPI-редирект HTTP `302`/`307` через контроллер.
    pub fn note_dpi_redirect(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        redirect: &DpiRedirect,
        until: Duration,
        now: Duration,
    ) {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note_dpi_redirect(rule, ip, strategy, redirect, until, now);
        self.publish_selection_status(false);
    }

    /// Пытается выполнить `auto_upgrade` для домена; строго учитывает `runtime.auto_switch()`.
    pub fn try_auto_upgrade(&mut self, rule: &RuleKey, now: Duration) -> Option<StrategyId> {
        let auto_switch = self.runtime.auto_switch();
        if !auto_switch {
            return None;
        }
        let upgraded = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_auto_upgrade(rule, auto_switch, now);
        if upgraded.is_some() {
            self.publish_selection_status(false);
        }
        upgraded
    }

    /// Обрабатывает `own_collapse` goodput для домена через контроллер.
    pub fn handle_goodput_collapse(
        &mut self,
        rule: &RuleKey,
        current_bps: u64,
        now: Duration,
    ) -> Option<StrategyId> {
        let switched = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .handle_goodput_collapse(rule, current_bps, now);
        if switched.is_some() {
            self.publish_selection_status(false);
        }
        switched
    }

    /// Заменяет карту кандидатов после config apply и снимает старые pins.
    ///
    /// Это явная диагностическая/тестовая операция. Живая замена policy
    /// snapshot использует [SelectorController::replace_policy], которая
    /// сохраняет привязки активных потоков.
    pub fn set_candidates(&mut self, candidates: BTreeMap<DomainName, Vec<StrategyId>>) {
        *self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            RuleCandidates::from_exact(candidates);
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_pins();
    }

    /// Применяет новые пороги и кандидатов, сохраняя активные pins.
    ///
    /// Так заменяется живой policy snapshot: новые потоки видят новый набор
    /// кандидатов, а уже привязанные доигрывают свою стратегию до
    /// complete_handshake или pin TTL. Домены и история наблюдений остаются.
    ///
    /// `now` — время самой замены из clock пакетного потока, а не время
    /// последнего решения: иначе last_seen домена сдвинулся бы назад, а
    /// починенная стратегия получила бы dwell, уже истёкший к моменту swap.
    pub fn replace_policy(
        &mut self,
        policy: SelectionPolicy,
        candidates: BTreeMap<DomainName, Vec<StrategyId>>,
        now: Duration,
    ) {
        self.replace_rules(policy, RuleCandidates::from_exact(candidates), now);
    }

    /// Применяет новые пороги и полный набор правил, сохраняя активные pins.
    ///
    /// Production-путь замены snapshot: suffix и IPv4 CIDR правила входят в
    /// тот же атомарный swap, что и exact-карта. Уже привязанные потоки
    /// доигрывают стратегию до complete_handshake или pin TTL.
    pub fn replace_rules(&mut self, policy: SelectionPolicy, rules: RuleCandidates, now: Duration) {
        {
            let mut selector = self
                .selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            selector.set_policy(policy);
            selector.reconcile_rules(&rules, now);
        }
        *self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
        self.publish_selection_status(true);
    }

    /// Применяет сохранённый ранг к текущему набору правил.
    ///
    /// Домены создаются только для совместимого состояния: устаревший
    /// отпечаток или timestamp из будущего не наполняют селектор чужими
    /// записями. Применение не меняет пакетных решений само по себе — это
    /// приоритет ранга, а не вердикт, и dwell time домена остаётся в силе.
    pub fn apply_learned(
        &mut self,
        seed: &LearnedSeed,
        now: Duration,
        wall_ms: u64,
    ) -> LearnedApplyReport {
        let skew_ms = u64::try_from(LEARNED_CLOCK_SKEW.as_millis()).unwrap_or(u64::MAX);
        let candidates = self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut selector = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seed.state.is_compatible(seed.fingerprint)
            && seed.state.saved_at_wall_ms <= wall_ms.saturating_add(skew_ms)
        {
            for entry in &seed.state.entries {
                if let Some(strategies) = candidates.candidates_for_rule_key(&entry.rule) {
                    if !strategies.is_empty() {
                        selector.ensure_key(entry.rule.clone(), strategies, now);
                    }
                }
            }
        }
        let report = seed
            .state
            .apply(&mut selector, seed.fingerprint, now, wall_ms);
        let changed = report.applied > 0;
        drop(selector);
        drop(candidates);
        if changed {
            // Пустой или устаревший файл не должен поднимать generation и
            // пересобирать снимок статуса.
            self.publish_selection_status(true);
        }
        report
    }

    /// Включает или выключает автоматическую запись handshake-исходов.
    ///
    /// Это явный административный переключатель: без него record_outcome
    /// ничего не меняет, а решение о стратегии остаётся прежним. RuntimePolicy
    /// его не несёт, поэтому config apply не может включить адаптацию молча.
    pub fn set_auto_switch(&mut self, enabled: bool) {
        self.runtime.set_auto_switch(enabled);
        self.publish_selection_status(true);
    }

    /// Возвращает состояние административного переключателя.
    #[must_use]
    pub fn auto_switch(&self) -> bool {
        self.runtime.auto_switch()
    }

    /// Возвращает снимок активных стратегий и причин смен.
    #[must_use]
    pub fn selection_status(&self) -> SelectionStatus {
        let mut status = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .selection_status(self.runtime.auto_switch());
        self.runtime.project_traffic(&mut status);
        status
    }

    /// Публикует снимок выбора, если generation изменилась или force=true.
    ///
    /// Порядок блокировок всегда `selector -> runtime.published`; мьютекс
    /// `runtime.traffic` читается уже после освобождения `selector`, чтобы
    /// исключить вложенный захват `traffic` под `selector`.
    fn publish_selection_status(&self, force: bool) {
        let (generation, mut status, rank) = {
            let selector = self
                .selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let generation = selector.status_generation();
            if !force && !self.runtime.needs_publish(generation) {
                return;
            }
            let status = selector.selection_status(self.runtime.auto_switch());
            let rank = RankSnapshot {
                captured_at: selector.last_now,
                entries: selector.rank_observations(),
            };
            (generation, status, rank)
        };
        self.runtime.project_traffic(&mut status);
        let policy = if force {
            PublishPolicy::ForceSameOrNewer
        } else {
            PublishPolicy::IfNewer
        };
        match self.runtime.publish_with_policy(generation, status, policy) {
            PublishOutcome::Published => self.runtime.publish_rank(rank),
            PublishOutcome::SkippedStale => {}
        }
    }

    /// Публикует текущий снимок ранга независимо от generation.
    ///
    /// Нужен на остановке packet thread: счётчики стратегий меняются и без
    /// изменения status-маркера, а финальный flush writer'а обязан видеть
    /// последние данные. Ошибки блокировки не фатальны: снимок останется
    /// прежним, как и при обычной публикации.
    pub fn publish_rank(&self) {
        let selector = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rank = RankSnapshot {
            captured_at: selector.last_now,
            entries: selector.rank_observations(),
        };
        drop(selector);
        self.runtime.publish_rank(rank);
    }

    /// Публикует снимок ранга не чаще раза в 30 секунд.
    ///
    /// Packet thread меняет счётчики стратегий без изменения status-маркера,
    /// поэтому без периодической публикации writer сохранял бы устаревший
    /// снимок и терял бы свежие свидетельства при аварии.
    fn maybe_publish_rank(&self, now: Duration) {
        {
            let mut last = self
                .rank_publish_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.is_some_and(|at| now.saturating_sub(at) < RANK_PUBLISH_INTERVAL) {
                return;
            }
            *last = Some(now);
        }
        self.publish_rank();
    }

    /// Возвращает привязанную стратегию потока.
    #[must_use]
    pub fn pinned_strategy(&self, flow: &FlowKey) -> Option<StrategyId> {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pinned_strategy(flow)
            .cloned()
    }

    /// Возвращает состояние домена.
    #[must_use]
    pub fn domain_state(&self, domain: &DomainName) -> Option<DomainState> {
        self.rule_state(&RuleKey::domain(domain.clone()))
    }

    /// Возвращает состояние по полному ключу правила.
    #[must_use]
    pub fn rule_state(&self, key: &RuleKey) -> Option<DomainState> {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rule_state(key)
            .cloned()
    }

    /// Возвращает состояние IPv4-правила.
    #[must_use]
    pub fn ipv4_state(&self, ip: Ipv4Addr) -> Option<DomainState> {
        self.rule_state(&RuleKey::ipv4(ip))
    }

    /// Возвращает снимок глобального breaker'а.
    #[must_use]
    pub fn global_breaker(&self) -> Breaker {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .global_breaker()
            .clone()
    }

    /// Возвращает версию наблюдаемого снимка выбора.
    #[must_use]
    pub fn status_generation(&self) -> u64 {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status_generation()
    }

    /// Снимает pin после завершения handshake.
    pub fn complete_handshake(&mut self, flow: &FlowKey) -> bool {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .complete_handshake(flow)
    }

    fn decide_with_now(
        &self,
        flow: &FlowKey,
        domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        let Some(domain) = domain else {
            return Decision::Direct;
        };
        if let Some(override_decision) = self.runtime.active_override_for(domain, now) {
            let mut flows = self
                .override_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            flows.retain(|_, seen_at| now.saturating_sub(*seen_at) < OVERRIDE_FLOW_TTL);
            if !flows.contains_key(flow) && flows.len() >= OVERRIDE_FLOWS_CAPACITY {
                if let Some((oldest, _)) = flows
                    .iter()
                    .min_by_key(|(_, seen_at)| *seen_at)
                    .map(|(key, at)| (*key, *at))
                {
                    flows.remove(&oldest);
                }
            }
            flows.insert(*flow, now);
            return override_decision;
        }
        {
            let mut flows = self
                .override_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !flows.is_empty() {
                flows.remove(flow);
            }
        }
        let (key, candidates, no_direct) = {
            let table = self
                .candidates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(list) = table.candidates_for(domain) else {
                return Decision::Direct;
            };
            let key = table.rule_key_for(domain);
            let no_direct = table.is_no_direct(domain) || table.is_rule_key_no_direct(&key);
            (key, list.to_vec(), no_direct)
        };
        let adaptive = self.runtime.auto_switch();
        let decision = {
            let mut selector = self
                .selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let decision = selector.decide_key_adaptive(flow, &key, &candidates, now, adaptive);
            if matches!(decision, Decision::Direct) && no_direct && !candidates.is_empty() {
                if let Some(strategy) = selector
                    .peek_active_strategy(&key, &candidates, now)
                    .or_else(|| candidates.first().cloned())
                {
                    Decision::Apply(strategy)
                } else {
                    decision
                }
            } else {
                decision
            }
        };
        self.publish_selection_status(false);
        decision
    }

    /// Принимает решение для потока без домена по IPv4 назначения.
    ///
    /// CIDR-правила живут только в [SelectorController], поэтому pipeline не
    /// видит список адресов. Состояние адресуется [RuleKey::Ipv4], а не
    /// DomainName: клиентский SNI вида `ip-<address>` остаётся обычным
    /// доменным ключом и не делит состояние с правилом по адресу. None
    /// означает, что правило не совпало: вызывающий обязан остаться direct.
    #[must_use]
    pub fn decide_ip(&self, flow: &FlowKey, ip: Ipv4Addr, now: Duration) -> Option<IpFlowDecision> {
        let candidates = self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let candidates = candidates.candidates_for_ip(ip)?;
        if candidates.is_empty() {
            return None;
        }
        let key = RuleKey::ipv4(ip);
        let mut last_now = self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *last_now = Some(last_now.map_or(now, |previous| previous.max(now)));
        drop(last_now);
        let adaptive = self.runtime.auto_switch();
        let decision = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .decide_key_adaptive(flow, &key, candidates, now, adaptive);
        self.publish_selection_status(false);
        Some(IpFlowDecision::new(ip, decision))
    }

    /// Возвращает true, когда включён пассивный failover без адаптации.
    ///
    /// Вызывается только после проверки auto_switch: адаптивный путь имеет
    /// приоритет и остаётся неизменным.
    fn passive_failover_enabled(&self) -> bool {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy()
            .passive_failover
    }
}

impl Controller for SelectorController {
    fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        let now = *self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(now) = now else {
            return Decision::Direct;
        };
        self.decide_with_now(flow, domain, now)
    }

    fn decide_at(
        &mut self,
        flow: &FlowKey,
        domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        let mut last_now = self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *last_now = Some(last_now.map_or(now, |previous| previous.max(now)));
        drop(last_now);
        let decision = self.decide_with_now(flow, domain, now);
        self.maybe_publish_rank(now);
        decision
    }

    fn decide_ip(&mut self, flow: &FlowKey, ip: Ipv4Addr, now: Duration) -> Option<IpFlowDecision> {
        let decision = SelectorController::decide_ip(self, flow, ip, now);
        self.maybe_publish_rank(now);
        decision
    }

    fn peek_strategy(
        &self,
        domain: Option<&DomainName>,
        ip: Ipv4Addr,
        now: Duration,
    ) -> Option<StrategyId> {
        if let Some(domain) = domain {
            if let Some(override_decision) = self.runtime.active_override_for(domain, now) {
                return match override_decision {
                    Decision::Apply(id) | Decision::Probe(id) => Some(id),
                    Decision::Direct | Decision::Quarantine(_) => None,
                };
            }
            let key = RuleKey::domain(domain.clone());
            let candidates = self
                .candidates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let list = candidates.candidates_for_rule_key(&key)?;
            return self
                .selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .peek_active_strategy(&key, list, now);
        }
        let candidates = self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = candidates.candidates_for_ip(ip)?;
        let key = RuleKey::ipv4(ip);
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peek_active_strategy(&key, list, now)
    }

    fn passive_timeout_active(&self) -> bool {
        if self.runtime.auto_switch() {
            return false;
        }
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy()
            .passive_failover
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn note_domain_evidence(&mut self, domain: &DomainName, evidence: ClassificationEvidence) {
        let key = {
            let table = self
                .candidates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if table.candidates_for(domain).is_none() {
                return;
            }
            table.rule_key_for(domain)
        };
        let changed = self
            .selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note_evidence(&key, evidence);
        if changed {
            self.publish_selection_status(false);
        }
    }

    fn network_changed(&mut self) {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .network_changed();
        // Ручные настройки и кандидаты живут отдельно от сетевых наблюдений.
        // Публикуем пустой ранг сразу, до очередного периода записи.
        self.publish_selection_status(true);
    }

    fn publish_traffic(&self, traffic: &crate::traffic::TrafficLedger) {
        // Presentation-only one-way projection: nothing here touches the
        // selector state, candidates or budget.
        self.runtime.publish_traffic(traffic.selection_traffic());
    }

    fn complete_flow(&mut self, flow: &FlowKey) {
        {
            let mut flows = self
                .override_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !flows.is_empty() {
                flows.remove(flow);
            }
        }
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .complete_handshake(flow);
    }

    fn is_override_flow(&self, flow: &FlowKey) -> bool {
        let now = *self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut flows = self
            .override_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(&seen_at) = flows.get(flow) else {
            return false;
        };
        if let Some(now) = now {
            if now.saturating_sub(seen_at) >= OVERRIDE_FLOW_TTL {
                flows.remove(flow);
                return false;
            }
        }
        true
    }

    fn record_success(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        if self.is_override_flow(flow) {
            return;
        }
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_success(domain, strategy, latency, now);
    }

    fn record_failure(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        if self.is_override_flow(flow) {
            return;
        }
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_failure_for_flow(flow, domain, strategy, latency, now);
    }

    /// Передаёт наблюдённый handshake-исход в селектор.
    ///
    /// Исход — сигнал качества, а не замена модели выбора: Success идёт в
    /// record_success и обновляет EWMA/Wilson/серию, Reset, Timeout и
    /// Retransmit — в record_failure. Retransmit уже ограничен бюджетом
    /// pipeline: обычная потеря TCP не доходит сюда.
    ///
    /// Пока auto_switch выключен и пассивный failover не разрешён, метод
    /// ничего не делает. Это единственная точка, через которую production
    /// pipeline влияет на оценки, поэтому выключенный переключатель сохраняет
    /// прежнее поведение без скрытой адаптации. Пассивный failover — не
    /// адаптация: ему нужен только сигнал отказа для доменного breaker'а, без
    /// StrategyScore и глобального breaker'а, а решение по-прежнему принимает
    /// stable_decision.
    fn record_outcome(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
    ) {
        if self.is_override_flow(flow) {
            return;
        }
        let ownership = self.flow_probe_ownership(flow);
        self.record_outcome_with_probe(flow, domain, strategy, outcome, latency, now, ownership);
    }

    fn flow_probe_ownership(&self, flow: &FlowKey) -> FlowProbeOwnership {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pin_probe_ownership(flow)
            .unwrap_or_default()
    }

    /// Передаёт исход с заранее захваченным владением пробой.
    ///
    /// Pipeline фиксирует владение при создании pending handshake, поэтому
    /// Timeout после истечения pin не теряет признак доменной пробы и не
    /// увеличивает глобальный breaker.
    #[allow(clippy::too_many_arguments)]
    fn record_outcome_with_probe(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        if self.is_override_flow(flow) {
            return;
        }
        if self.auto_switch() {
            self.selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_outcome_owned(
                    &RuleKey::domain(domain.clone()),
                    strategy,
                    outcome,
                    latency,
                    now,
                    ownership,
                );
            // Probe verdicts and quarantine transitions are status-visible. The
            // publication is generation-gated, so ordinary outcomes that change
            // nothing observable do not copy the domain list.
            self.publish_selection_status(false);
            return;
        }
        if !self.passive_failover_enabled() {
            return;
        }
        // Passive failover only needs the breaker signal: scores and the
        // global breaker stay untouched, exactly as with the gate off.
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_breaker_outcome(&RuleKey::domain(domain.clone()), strategy, outcome, now);
        self.publish_selection_status(false);
    }

    /// Передаёт исход для полного ключа правила.
    ///
    /// Pipeline фиксирует ключ при создании pending handshake, поэтому исход
    /// IPv4-правила не может попасть в состояние одноимённого домена.
    #[allow(clippy::too_many_arguments)]
    fn record_outcome_for_key_with_probe(
        &mut self,
        flow: &FlowKey,
        key: &RuleKey,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        if self.is_override_flow(flow) {
            return;
        }
        if self.auto_switch() {
            self.selector
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_outcome_owned(key, strategy, outcome, latency, now, ownership);
            self.publish_selection_status(false);
            return;
        }
        if !self.passive_failover_enabled() {
            return;
        }
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_breaker_outcome(key, strategy, outcome, now);
        self.publish_selection_status(false);
    }

    /// Передаёт IP-вердикты адреса (TcpFailing, Intercepted) в селектор.
    ///
    /// Вердикты глушат пассивную смену на этом адресе. Время берётся из
    /// последнего решения packet thread: у control-plane пути своего
    /// монотонного часа нет.
    fn note_ip_state(&mut self, ip: Ipv4Addr, tcp_failing: bool, intercepted: bool, now: Duration) {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note_ip_state(ip, tcp_failing, intercepted, now);
        // Переход гейта виден без решения: снимок обязан уйти в runtime.
        self.publish_selection_status(false);
    }

    fn note_verdict_ban(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        kind: Verdict,
        until: Duration,
    ) {
        let now = *self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(now) = now else {
            return;
        };
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note_verdict_ban(rule, ip, strategy, kind, until, now);
        self.publish_selection_status(false);
    }

    fn auto_switch(&self) -> bool {
        self.runtime.auto_switch()
    }

    fn handle_goodput_collapse(
        &mut self,
        rule: &RuleKey,
        current_bps: u64,
        now: Duration,
    ) -> Option<StrategyId> {
        SelectorController::handle_goodput_collapse(self, rule, current_bps, now)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        switch_delta, DomainTraffic, SelectionPolicy, SelectionRuntime, SelectionStatus,
        SelectionTraffic, Selector, SelectorController, TrafficAttribution,
        OVERRIDE_FLOWS_CAPACITY,
    };
    use crate::breaker::CircuitBreaker;
    use crate::domain_state::WouldSwitchReason;
    use crate::learned::LearnedState;
    use crate::rules::RuleKey;
    use crate::traits::{Controller, FlowProbeOwnership, HandshakeOutcome};
    use crate::verdicts::Verdict;
    use adpi_model::{Decision, DomainName, FlowKey, Protocol, StrategyId};
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn switch_delta_publishes_the_recreated_state_count() {
        assert_eq!(switch_delta(0, 1), 1);
        assert_eq!(switch_delta(3, 5), 2, "normal deltas stay increments");
        assert_eq!(switch_delta(3, 3), 0, "no change publishes nothing");

        // after < before means the domain state was evicted and recreated
        // inside one decision: the new generation starts its own count, so the
        // whole new count is published instead of a saturating zero.
        assert_eq!(switch_delta(3, 1), 1);
        assert_eq!(switch_delta(3, 0), 0);
    }

    fn shadow_flow(src_port: u16) -> FlowKey {
        FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            src_port,
            443,
            Protocol::Tcp,
        )
    }

    #[test]
    fn a_verdict_ban_is_reported_in_status_without_changing_the_decision() {
        let domain = DomainName::parse("shadow.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);

        assert_eq!(
            selector.decide(&shadow_flow(40_000), &domain, &candidates, Duration::ZERO),
            Decision::Apply(a.clone())
        );
        selector.note_verdict_ban(
            &key,
            Ipv4Addr::new(198, 51, 100, 20),
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert_eq!(
            selector.decide(&shadow_flow(40_001), &domain, &candidates, Duration::ZERO),
            Decision::Apply(a.clone()),
            "shadow must keep the applied strategy"
        );

        let status = selector.selection_status(false);
        let would = status.domains[0]
            .would_switch
            .as_ref()
            .expect("status carries the shadow projection");
        assert_eq!(would.candidate, b);
        assert_eq!(would.reason, WouldSwitchReason::Verdict);
        assert_eq!(would.evidence, "tls_failing");
    }

    #[test]
    fn a_verdict_ban_bumps_the_status_generation() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("gen.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        selector.decide(&shadow_flow(40_900), &domain, &candidates, Duration::ZERO);
        let before = selector.status_generation();

        selector.note_verdict_ban(
            &key,
            Ipv4Addr::new(198, 51, 100, 20),
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        assert!(
            selector.status_generation() > before,
            "a new would-switch must be publishable"
        );
        assert!(selector.selection_status(false).domains[0]
            .would_switch
            .is_some());
    }
    #[test]
    fn repeated_decisions_with_a_live_ban_do_not_bump_the_generation() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("gen2.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        selector.decide(&shadow_flow(41_000), &domain, &candidates, Duration::ZERO);
        selector.note_verdict_ban(
            &key,
            Ipv4Addr::new(198, 51, 100, 20),
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        selector.decide(
            &shadow_flow(41_001),
            &domain,
            &candidates,
            Duration::from_secs(2),
        );
        let stable = selector.status_generation();
        // Тот же бан и тот же would-switch: новый поток не должен менять
        // поколение и пересобирать весь status.
        selector.decide(
            &shadow_flow(41_002),
            &domain,
            &candidates,
            Duration::from_secs(3),
        );
        assert_eq!(selector.status_generation(), stable);
    }
    #[test]
    fn an_ip_state_transition_refreshes_the_status_without_a_decision() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("gate.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        // Адрес решения shadow_flow.
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        // Решение на этом адресе и бан стратегии: would-switch виден.
        selector.decide(&shadow_flow(42_500), &domain, &candidates, Duration::ZERO);
        selector.note_verdict_ban(
            &key,
            ip,
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        assert!(selector.selection_status(false).domains[0]
            .would_switch
            .is_some());
        let before = selector.status_generation();

        // Адрес стал TCP-мёртвым: pipeline уходит в forward без решения, но
        // статус обязан перестать обещать failover и поднять generation.
        selector.note_ip_state(ip, true, false, Duration::from_secs(2));
        assert!(selector.status_generation() > before);
        assert!(selector.selection_status(false).domains[0]
            .would_switch
            .is_none());
    }
    #[test]
    fn an_ip_gate_transition_reaches_the_published_runtime() {
        let domain = DomainName::parse("runtime.example.com").expect("valid domain");
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let mut map = BTreeMap::new();
        map.insert(domain.clone(), candidates.to_vec());
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let runtime = Arc::new(SelectionRuntime::new());
        let mut controller = SelectorController::with_runtime(policy, map, Arc::clone(&runtime));
        use crate::traits::Controller;
        let flow = shadow_flow(43_500);
        controller.decide_at(&flow, Some(&domain), Duration::from_secs(1));
        let key = RuleKey::domain(domain.clone());
        // Trait-путь бана берёт время последнего решения.
        Controller::note_verdict_ban(
            &mut controller,
            &key,
            Ipv4Addr::new(198, 51, 100, 20),
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
        );
        controller.publish_selection_status(true);
        let before = runtime.status();
        assert!(before.domains[0].would_switch.is_some());

        // Без решения: гейт адреса должен дойти до runtime сразу.
        controller.note_ip_state(
            Ipv4Addr::new(198, 51, 100, 20),
            true,
            false,
            Duration::from_secs(2),
        );
        let after = runtime.status();
        assert!(
            after.domains[0].would_switch.is_none(),
            "the published snapshot must drop an impossible failover"
        );
    }
    #[test]
    fn an_expired_ip_gate_is_cleared_by_a_fresh_observation() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("expire.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        selector.decide(&shadow_flow(42_900), &domain, &candidates, Duration::ZERO);
        selector.note_verdict_ban(
            &key,
            ip,
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        selector.note_ip_state(ip, true, false, Duration::from_secs(2));
        assert!(selector.selection_status(false).domains[0]
            .would_switch
            .is_none());

        // Окно IP-вердикта истекло; свежее наблюдение уже не блокирует, и
        // переход обязан вернуть shadow-проекцию, хотя blocked(now) и до, и
        // после равен false.
        let after_window = crate::verdicts::DEFAULT_VERDICT_WINDOW + Duration::from_secs(3);
        selector.note_ip_state(ip, false, false, after_window);
        assert!(
            selector.selection_status(false).domains[0]
                .would_switch
                .is_some(),
            "the ban is visible again after the IP window expires"
        );
    }

    #[test]
    fn an_expiry_due_event_on_feedback_refreshes_the_projection() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            min_samples: 0,
            ..SelectionPolicy::default()
        };
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("feedback.example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        let ip = Ipv4Addr::new(198, 51, 100, 20);
        selector.decide(&shadow_flow(43_000), &domain, &candidates, Duration::ZERO);
        selector.note_verdict_ban(
            &key,
            ip,
            &a,
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        selector.note_ip_state(ip, true, false, Duration::from_secs(2));
        // Никаких решений: только исход приходит после истечения окна.
        let after_window = crate::verdicts::DEFAULT_VERDICT_WINDOW + Duration::from_secs(5);
        selector.record_success(&domain, &a, Duration::from_millis(5), after_window);
        assert!(
            selector.selection_status(false).domains[0]
                .would_switch
                .is_some(),
            "a due expiry consumed by feedback must refresh the projection"
        );
    }
    #[test]
    fn the_passive_deadline_follows_the_runtime_adaptive_gate() {
        let domain = DomainName::parse("deadline.example.com").expect("valid domain");
        let mut map = BTreeMap::new();
        map.insert(domain.clone(), vec![StrategyId::new("a")]);
        let policy = SelectionPolicy {
            passive_failover: true,
            ..SelectionPolicy::default()
        };
        let mut controller = SelectorController::new(policy, map);
        assert!(controller.passive_timeout_active());
        controller.set_auto_switch(true);
        assert!(
            !controller.passive_timeout_active(),
            "adaptive mode must keep the flow_ttl handshake deadline"
        );
    }
    #[test]
    fn the_passive_deadline_gate_works_in_both_directions() {
        let mut controller = SelectorController::new(
            SelectionPolicy {
                passive_failover: true,
                ..SelectionPolicy::default()
            },
            BTreeMap::new(),
        );
        controller.set_auto_switch(true);
        assert!(!controller.passive_timeout_active());
        controller.set_auto_switch(false);
        assert!(
            controller.passive_timeout_active(),
            "turning adaptation off must restore the passive deadline"
        );
    }
    #[test]
    fn an_ip_verdict_only_blocks_its_own_address_and_expires() {
        let mut selector = Selector::new(SelectionPolicy::default());
        let a = Ipv4Addr::new(198, 51, 100, 30);
        let b = Ipv4Addr::new(198, 51, 100, 31);
        selector.note_ip_state(a, true, false, Duration::ZERO);
        assert!(selector.ip_blocked(a, Duration::ZERO));
        assert!(
            !selector.ip_blocked(b, Duration::ZERO),
            "a dead address must not block another"
        );
        // Окно истекло: наблюдение снимается само.
        assert!(!selector.ip_blocked(
            a,
            crate::verdicts::DEFAULT_VERDICT_WINDOW + Duration::from_secs(1)
        ));
        // Свежее решение снимает блок, а не только продлевает наблюдение.
        selector.note_ip_state(a, false, false, Duration::from_secs(2));
        assert!(!selector.ip_blocked(a, Duration::from_secs(3)));
    }
    #[test]
    fn a_verdict_ban_for_an_unknown_rule_creates_no_domain() {
        let mut selector = Selector::new(SelectionPolicy::default());
        let unknown = RuleKey::domain(DomainName::parse("unknown.example.com").expect("valid"));

        selector.note_verdict_ban(
            &unknown,
            Ipv4Addr::new(198, 51, 100, 21),
            &StrategyId::new("a"),
            Verdict::TlsFailing,
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert!(selector.rule_state(&unknown).is_none());
    }

    #[test]
    fn the_runtime_status_includes_the_published_traffic() {
        let runtime = SelectionRuntime::new();
        runtime.publish_with_policy(
            0,
            SelectionStatus::default(),
            super::PublishPolicy::ForceSameOrNewer,
        );
        let mut summary = SelectionTraffic::default();
        summary.global_losses.insert(TrafficAttribution::IdleGap, 2);
        runtime.publish_traffic(summary);
        let status = runtime.status();
        assert_eq!(
            status.traffic_losses.get(&TrafficAttribution::IdleGap),
            Some(&2),
            "the runtime status projects traffic at read time"
        );
    }

    #[test]
    fn traffic_keeps_client_and_server_bytes_separate() {
        let mut traffic = DomainTraffic::default();
        assert!(
            !traffic.is_attributed(),
            "no packets means nothing attributed"
        );

        traffic.attribute_client(120);
        traffic.attribute_client(30);
        traffic.attribute_server(900);

        assert_eq!(traffic.client_packets, 2);
        assert_eq!(traffic.client_bytes_after_hello, 150);
        assert_eq!(traffic.server_packets, 1);
        assert_eq!(traffic.server_bytes_after_hello, 900);
        traffic.mark_attributed();
        assert!(traffic.is_attributed());
    }

    #[test]
    fn traffic_separates_a_measured_zero_from_an_unattributed_reason() {
        let mut measured = DomainTraffic::default();
        measured.mark_attributed();
        assert!(measured.is_attributed());
        assert_eq!(measured.attribution, Some(TrafficAttribution::Attributed));
        assert_eq!(
            measured.server_bytes_after_hello, 0,
            "a hello with no post-hello bytes is a measured zero"
        );

        let mut lost = DomainTraffic::default();
        lost.mark_unattributed(TrafficAttribution::IdleGap);
        assert!(!lost.is_attributed());
        assert_eq!(lost.attribution, Some(TrafficAttribution::IdleGap));
    }

    #[test]
    fn a_merge_flags_saturation_instead_of_clamping_silently() {
        let mut target = DomainTraffic {
            server_bytes_after_hello: u64::MAX,
            ..DomainTraffic::default()
        };
        let mut other = DomainTraffic::default();
        other.attribute_server(10);
        target.merge(other);
        assert_eq!(target.server_bytes_after_hello, u64::MAX);
        assert!(target.saturated, "a merged clamp is visible");
    }

    #[test]
    fn traffic_saturation_is_flagged_not_silent() {
        let mut traffic = DomainTraffic {
            server_bytes_after_hello: u64::MAX,
            ..DomainTraffic::default()
        };
        traffic.attribute_server(10);
        assert_eq!(traffic.server_bytes_after_hello, u64::MAX);
        assert!(traffic.saturated, "a clamp must be visible");
    }

    #[test]
    fn note_ip_state_skips_unblocked_entries() {
        let mut selector = Selector::new(SelectionPolicy::default());
        let ip_a = Ipv4Addr::new(198, 51, 100, 40);
        let ip_b = Ipv4Addr::new(198, 51, 100, 41);

        selector.note_ip_state(ip_a, false, false, Duration::from_secs(1));
        assert!(
            selector.ip_states.is_empty(),
            "healthy (!blocked_before && !blocked_after) must not pollute ip_states"
        );

        selector.note_ip_state(ip_b, true, false, Duration::from_secs(2));
        assert_eq!(selector.ip_states.len(), 1);
        assert!(selector.ip_blocked(ip_b, Duration::from_secs(2)));

        selector.note_ip_state(ip_b, false, false, Duration::from_secs(3));
        assert!(
            selector.ip_states.is_empty(),
            "clearing a blocked IP must remove the entry rather than leaving (false, false)"
        );
        assert!(!selector.ip_blocked(ip_b, Duration::from_secs(4)));
    }

    #[test]
    fn test_override_matches_exact_and_subdomains_only() {
        let apex = DomainName::parse("youtube.com").expect("valid");
        let www = DomainName::parse("www.youtube.com").expect("valid");
        let lookalike = DomainName::parse("myyoutube.com").expect("valid");
        let runtime = SelectionRuntime::new();

        runtime.set_test_override(
            apex.clone(),
            Some(StrategyId::new("tls_split")),
            Duration::from_secs(10),
        );
        assert_eq!(
            runtime.active_override_for(&apex, Duration::from_secs(1)),
            Some(Decision::Apply(StrategyId::new("tls_split")))
        );
        assert_eq!(
            runtime.active_override_for(&www, Duration::from_secs(1)),
            Some(Decision::Apply(StrategyId::new("tls_split")))
        );
        assert_eq!(
            runtime.active_override_for(&lookalike, Duration::from_secs(1)),
            None
        );

        runtime.set_test_override(www.clone(), None, Duration::from_secs(10));
        assert_eq!(
            runtime.active_override_for(&www, Duration::from_secs(1)),
            Some(Decision::Direct)
        );
        assert_eq!(
            runtime.active_override_for(&apex, Duration::from_secs(1)),
            None,
            "subdomain override must not match parent apex"
        );
    }

    #[test]
    fn test_override_expires_by_clock_and_by_instant() {
        let domain = DomainName::parse("youtube.com").expect("valid");
        let runtime = SelectionRuntime::new();

        runtime.set_test_override(
            domain.clone(),
            Some(StrategyId::new("tls_fake_sni")),
            Duration::from_secs(5),
        );
        assert!(runtime
            .active_override_for(&domain, Duration::from_secs(100))
            .is_some());
        assert!(runtime
            .active_override_for(&domain, Duration::from_secs(104))
            .is_some());
        assert_eq!(
            runtime.active_override_for(&domain, Duration::from_secs(105)),
            None,
            "override must expire deterministically once first_clock + ttl elapses"
        );

        runtime.set_test_override(
            domain.clone(),
            Some(StrategyId::new("tls_fake_sni")),
            Duration::from_secs(10),
        );
        {
            let mut guard = runtime
                .test_override
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let active = guard.as_mut().expect("override active");
            active.expires_at_instant = std::time::Instant::now() - Duration::from_millis(1);
        }
        assert_eq!(
            runtime.active_override_for(&domain, Duration::from_secs(100)),
            None,
            "override must expire when Instant::now() passes expires_at_instant"
        );
    }

    #[test]
    fn test_override_controller_returns_strategy_and_direct_including_unlisted_domain() {
        let allowed = DomainName::parse("example.com").expect("valid domain");
        let allowed_sub = DomainName::parse("cdn.example.com").expect("valid subdomain");
        let unlisted = DomainName::parse("unlisted.example.net").expect("valid unlisted domain");
        let primary = StrategyId::new("tls_split");
        let override_strategy = StrategyId::new("tls_fake_sni");

        let mut candidates = BTreeMap::new();
        candidates.insert(
            allowed.clone(),
            vec![primary.clone(), override_strategy.clone()],
        );

        let runtime = Arc::new(SelectionRuntime::new());
        let mut controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );

        runtime.set_test_override(
            allowed.clone(),
            Some(override_strategy.clone()),
            Duration::from_secs(10),
        );
        let f1 = shadow_flow(41_001);
        let f2 = shadow_flow(41_002);
        assert_eq!(
            controller.decide_at(&f1, Some(&allowed), Duration::from_secs(1)),
            Decision::Apply(override_strategy.clone())
        );
        assert_eq!(
            controller.decide_at(&f2, Some(&allowed_sub), Duration::from_secs(1)),
            Decision::Apply(override_strategy.clone())
        );
        assert!(controller.is_override_flow(&f1));
        assert!(controller.is_override_flow(&f2));

        // Domain outside allowlist / rules must still receive overridden strategy.
        runtime.set_test_override(
            unlisted.clone(),
            Some(override_strategy.clone()),
            Duration::from_secs(10),
        );
        let f3 = shadow_flow(41_003);
        assert_eq!(
            controller.decide_at(&f3, Some(&unlisted), Duration::from_secs(2)),
            Decision::Apply(override_strategy)
        );
        assert!(controller.is_override_flow(&f3));
        assert!(
            controller.domain_state(&unlisted).is_none(),
            "override must not materialize DomainState for unlisted domain"
        );

        // Direct override (None) works both outside allowlist and on allowlisted domains.
        runtime.set_test_override(unlisted.clone(), None, Duration::from_secs(10));
        let f4 = shadow_flow(41_004);
        assert_eq!(
            controller.decide_at(&f4, Some(&unlisted), Duration::from_secs(3)),
            Decision::Direct
        );
        assert!(controller.is_override_flow(&f4));

        runtime.set_test_override(allowed.clone(), None, Duration::from_secs(10));
        let f5 = shadow_flow(41_005);
        assert_eq!(
            controller.decide_at(&f5, Some(&allowed), Duration::from_secs(4)),
            Decision::Direct
        );
        assert!(controller.is_override_flow(&f5));

        runtime.clear_test_override();
        let f6 = shadow_flow(41_006);
        let f7 = shadow_flow(41_007);
        assert_eq!(
            controller.decide_at(&f6, Some(&unlisted), Duration::from_secs(5)),
            Decision::Direct
        );
        assert_eq!(
            controller.decide_at(&f7, Some(&allowed), Duration::from_secs(5)),
            Decision::Apply(primary)
        );
    }

    #[test]
    fn network_change_drops_rank_and_retains_manual_choice_with_the_same_rules() {
        let domain = DomainName::parse("example.com").unwrap();
        let first = StrategyId::new("first");
        let second = StrategyId::new("second");
        let allowed = vec![first.clone(), second.clone()];
        let candidates = BTreeMap::from([(domain.clone(), allowed.clone())]);
        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let mut controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );
        let flow = shadow_flow(42_000);
        let now = Duration::from_secs(1);
        assert_eq!(
            controller.decide_at(&flow, Some(&domain), now),
            Decision::Apply(first.clone())
        );
        controller.record_outcome(
            &flow,
            &domain,
            &first,
            HandshakeOutcome::Success,
            Duration::ZERO,
            now,
        );
        controller.publish_rank();
        assert_eq!(runtime.rank_snapshot().entries.len(), 1);
        runtime.set_test_override(
            domain.clone(),
            Some(second.clone()),
            Duration::from_secs(30),
        );
        controller.network_changed();
        assert!(runtime.rank_snapshot().entries.is_empty());
        assert!(controller.pinned_strategy(&flow).is_none());
        assert!(controller.domain_state(&domain).is_none());
        assert!(runtime.auto_switch());
        assert_eq!(
            controller.decide_at(&shadow_flow(42_001), Some(&domain), now),
            Decision::Apply(second)
        );
        runtime.clear_test_override();
        assert_eq!(
            controller.decide_at(&shadow_flow(42_002), Some(&domain), now),
            Decision::Apply(first)
        );
        assert_eq!(
            controller
                .domain_state(&domain)
                .expect("domain")
                .candidates(),
            allowed
        );
    }

    #[test]
    fn test_override_consecutive_failures_do_not_trip_breakers_or_mutate_learned_rank() {
        let allowed = DomainName::parse("example.com").expect("valid domain");
        let unlisted = DomainName::parse("unlisted.example.net").expect("valid unlisted domain");
        let primary = StrategyId::new("tls_split");
        let alt = StrategyId::new("tls_fake_sni");

        let mut candidates = BTreeMap::new();
        candidates.insert(allowed.clone(), vec![primary.clone(), alt.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        runtime.set_auto_switch(true);
        let mut controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );

        // Seed baseline normal observation so DomainState and RankSnapshot are non-empty.
        let baseline_flow = shadow_flow(42_000);
        assert_eq!(
            controller.decide_at(&baseline_flow, Some(&allowed), Duration::from_secs(1)),
            Decision::Apply(primary.clone())
        );
        controller.record_outcome(
            &baseline_flow,
            &allowed,
            &primary,
            HandshakeOutcome::Success,
            Duration::from_millis(20),
            Duration::from_secs(1) + Duration::from_millis(20),
        );
        controller.complete_flow(&baseline_flow);
        controller.publish_rank();
        let baseline_rank = runtime.rank_snapshot();
        let baseline_learned = LearnedState::capture_observations(
            &baseline_rank.entries,
            77,
            Duration::from_secs(2),
            1_700_000_000_000,
        );
        assert_eq!(baseline_learned.entries.len(), 1);
        assert_eq!(baseline_learned.entries[0].attempts, 1);
        assert_eq!(baseline_learned.entries[0].successes, 1);

        // 15 consecutive override failures across record_outcome, record_failure, and
        // record_outcome_with_probe (exceeding both domain breaker=3 and global breaker=12).
        runtime.set_test_override(
            allowed.clone(),
            Some(primary.clone()),
            Duration::from_secs(30),
        );
        for idx in 0_u16..5 {
            let flow = shadow_flow(42_100 + idx);
            let now = Duration::from_secs(2 + u64::from(idx));
            assert_eq!(
                controller.decide_at(&flow, Some(&allowed), now),
                Decision::Apply(primary.clone())
            );
            controller.record_outcome(
                &flow,
                &allowed,
                &primary,
                HandshakeOutcome::Reset,
                Duration::from_millis(30),
                now + Duration::from_millis(30),
            );
            controller.complete_flow(&flow);
        }
        for idx in 5_u16..10 {
            let flow = shadow_flow(42_100 + idx);
            let now = Duration::from_secs(2 + u64::from(idx));
            assert_eq!(
                controller.decide_at(&flow, Some(&allowed), now),
                Decision::Apply(primary.clone())
            );
            controller.record_failure(
                &flow,
                &allowed,
                &primary,
                Duration::from_millis(40),
                now + Duration::from_millis(40),
            );
            controller.complete_flow(&flow);
        }

        // Clear override BEFORE handshake completes for the next 5 flows: they were
        // already recorded in override_flows and must stay isolated.
        let mut pre_clear_flows = Vec::new();
        for idx in 10_u16..15 {
            let flow = shadow_flow(42_100 + idx);
            let now = Duration::from_secs(2 + u64::from(idx));
            assert_eq!(
                controller.decide_at(&flow, Some(&allowed), now),
                Decision::Apply(primary.clone())
            );
            pre_clear_flows.push((flow, now));
        }

        // Also record a failure for an unlisted domain under override before clearing.
        runtime.set_test_override(unlisted.clone(), Some(alt.clone()), Duration::from_secs(30));
        let unlisted_flow = shadow_flow(42_150);
        assert_eq!(
            controller.decide_at(&unlisted_flow, Some(&unlisted), Duration::from_secs(18)),
            Decision::Apply(alt.clone())
        );

        runtime.clear_test_override();

        for (flow, now) in pre_clear_flows {
            assert!(
                controller.is_override_flow(&flow),
                "flow decided under override must remain marked after clear_test_override"
            );
            controller.record_outcome_with_probe(
                &flow,
                &allowed,
                &primary,
                HandshakeOutcome::Timeout,
                Duration::from_secs(5),
                now + Duration::from_secs(5),
                FlowProbeOwnership::default(),
            );
            controller.complete_flow(&flow);
            assert!(!controller.is_override_flow(&flow));
        }

        assert!(controller.is_override_flow(&unlisted_flow));
        controller.record_outcome(
            &unlisted_flow,
            &unlisted,
            &alt,
            HandshakeOutcome::Reset,
            Duration::from_millis(50),
            Duration::from_secs(19),
        );
        controller.complete_flow(&unlisted_flow);

        let check_now = Duration::from_secs(25);
        let state = controller
            .domain_state(&allowed)
            .expect("baseline domain state remains present");
        let breaker = state
            .breaker(&primary)
            .expect("primary candidate breaker exists");
        assert_eq!(breaker.state(), CircuitBreaker::Closed);
        assert_eq!(breaker.failures_in_window(check_now), 0);
        let score = state.score(&primary).expect("primary score exists");
        assert_eq!(score.attempts(), 1);
        assert_eq!(score.successes(), 1);
        assert_eq!(score.consecutive_failures(), 0);
        assert_eq!(state.current(), Some(&primary));
        assert_eq!(state.switch_budget().count(check_now), 0);
        assert!(controller.domain_state(&unlisted).is_none());

        let global = controller.global_breaker();
        assert_eq!(global.state(), CircuitBreaker::Closed);
        assert_eq!(global.failures_in_window(check_now), 0);

        controller.publish_rank();
        let after_rank = runtime.rank_snapshot();
        assert_eq!(after_rank.entries, baseline_rank.entries);
        let after_learned = LearnedState::capture_observations(
            &after_rank.entries,
            77,
            Duration::from_secs(2),
            1_700_000_000_000,
        );
        assert_eq!(after_learned.entries, baseline_learned.entries);

        // Normal flow after override ends still gets the regular strategy without degradation.
        let normal_after = shadow_flow(42_200);
        assert!(!controller.is_override_flow(&normal_after));
        assert_eq!(
            controller.decide_at(&normal_after, Some(&allowed), check_now),
            Decision::Apply(primary)
        );
    }

    #[test]
    fn test_override_complete_flow_clears_entry_and_capacity_evicts_oldest() {
        let domain = DomainName::parse("example.com").expect("valid domain");
        let strategy = StrategyId::new("tls_split");
        let mut candidates = BTreeMap::new();
        candidates.insert(domain.clone(), vec![strategy.clone()]);

        let runtime = Arc::new(SelectionRuntime::new());
        let mut controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            candidates,
            Arc::clone(&runtime),
        );
        runtime.set_test_override(
            domain.clone(),
            Some(strategy.clone()),
            Duration::from_secs(60),
        );

        let single_flow = shadow_flow(43_000);
        assert_eq!(
            controller.decide_at(&single_flow, Some(&domain), Duration::from_secs(1)),
            Decision::Apply(strategy.clone())
        );
        assert!(controller.is_override_flow(&single_flow));
        controller.complete_flow(&single_flow);
        assert!(
            !controller.is_override_flow(&single_flow),
            "complete_flow must remove flow from override_flows"
        );

        let mut oldest_flow = None;
        for idx in 0..OVERRIDE_FLOWS_CAPACITY {
            let port = 44_000_u16 + u16::try_from(idx).expect("port offset fits in u16");
            let flow = shadow_flow(port);
            if oldest_flow.is_none() {
                oldest_flow = Some(flow);
            }
            let now = Duration::from_secs(10) + Duration::from_millis(idx as u64);
            assert_eq!(
                controller.decide_at(&flow, Some(&domain), now),
                Decision::Apply(strategy.clone())
            );
        }
        let oldest_flow = oldest_flow.expect("capacity > 0");
        assert_eq!(
            controller
                .override_flows
                .lock()
                .expect("override_flows lock")
                .len(),
            OVERRIDE_FLOWS_CAPACITY
        );
        assert!(controller.is_override_flow(&oldest_flow));

        let extra_flow =
            shadow_flow(44_000 + u16::try_from(OVERRIDE_FLOWS_CAPACITY).expect("fits"));
        let extra_now =
            Duration::from_secs(10) + Duration::from_millis(OVERRIDE_FLOWS_CAPACITY as u64);
        assert_eq!(
            controller.decide_at(&extra_flow, Some(&domain), extra_now),
            Decision::Apply(strategy)
        );
        assert_eq!(
            controller
                .override_flows
                .lock()
                .expect("override_flows lock")
                .len(),
            OVERRIDE_FLOWS_CAPACITY,
            "override_flows must stay bounded at OVERRIDE_FLOWS_CAPACITY"
        );
        assert!(
            !controller.is_override_flow(&oldest_flow),
            "oldest override flow must be evicted when capacity is reached"
        );
        assert!(controller.is_override_flow(&extra_flow));
    }

    #[test]
    fn peek_active_strategy_and_peek_strategy_are_read_only_and_honor_precedence() {
        use crate::{AttemptOutcome, DomainState, RuleCandidates, RuleIndex};

        let domain = DomainName::parse("example.com").expect("valid domain");
        let missing_domain = DomainName::parse("no-candidates.example").expect("valid domain");
        let ip = Ipv4Addr::new(198, 51, 100, 42);
        let s1 = StrategyId::new("s1");
        let s2 = StrategyId::new("s2");
        let s_ip = StrategyId::new("s_ip");
        let s_override = StrategyId::new("s_override");

        let mut domain_candidates = BTreeMap::new();
        domain_candidates.insert(domain.clone(), vec![s1.clone(), s2.clone()]);
        let mut index = RuleIndex::default();
        index.insert_ipv4(
            adpi_model::Ipv4Cidr::parse("198.51.100.42/32").expect("valid cidr"),
            vec![s_ip.clone()],
        );
        let rule_candidates = RuleCandidates::new(domain_candidates.clone(), index);

        let runtime = Arc::new(SelectionRuntime::new());
        let controller = SelectorController::with_runtime(
            SelectionPolicy::default(),
            domain_candidates,
            Arc::clone(&runtime),
        );
        *controller.candidates.lock().expect("candidates lock") = rule_candidates;

        let now = Duration::from_secs(100);
        let before_gen = controller
            .selector
            .lock()
            .expect("selector lock")
            .status_generation();
        let before_last_now = *controller.last_now.lock().expect("last_now lock");
        let before_override_flows = controller
            .override_flows
            .lock()
            .expect("override_flows lock")
            .len();

        // 1. Default domain peek picks first candidate.
        assert_eq!(
            Controller::peek_strategy(&controller, Some(&domain), ip, now),
            Some(s1.clone())
        );

        // 2. Some(domain) with no domain candidates must NOT fall through to IP.
        assert_eq!(
            Controller::peek_strategy(&controller, Some(&missing_domain), ip, now),
            None
        );

        // 3. None domain falls back to IP candidates.
        assert_eq!(
            Controller::peek_strategy(&controller, None, ip, now),
            Some(s_ip.clone())
        );

        // 4. Direct override on Some(domain) returns None and must NOT fall through to IP.
        runtime.set_test_override(domain.clone(), None, Duration::from_secs(60));
        assert_eq!(
            Controller::peek_strategy(&controller, Some(&domain), ip, now),
            None
        );

        // 5. Apply override on Some(domain) wins over domain candidates.
        runtime.set_test_override(
            domain.clone(),
            Some(s_override.clone()),
            Duration::from_secs(60),
        );
        assert_eq!(
            Controller::peek_strategy(&controller, Some(&domain), ip, now),
            Some(s_override)
        );
        runtime.clear_test_override();

        // 6. Quarantine skipping in Selector::peek_active_strategy (and via peek_strategy).
        let key = RuleKey::domain(domain.clone());
        let list = vec![s1.clone(), s2.clone()];
        {
            let mut sel = controller.selector.lock().expect("selector lock");
            let policy = sel.policy;
            let failures = policy.breaker.failures;
            {
                let entry = sel
                    .domains
                    .entry(key.clone())
                    .or_insert_with(|| DomainState::new(key.clone(), &list, policy, now));
                // Trigger breaker quarantine on s1.
                for _ in 0..failures {
                    let _ =
                        entry.observe(&s1, AttemptOutcome::Failure, Duration::from_millis(10), now);
                }
            }
            assert_eq!(
                sel.peek_active_strategy(&key, &list, now),
                Some(s2.clone()),
                "quarantined current strategy must be skipped"
            );
            {
                let entry = sel.domains.get_mut(&key).expect("entry exists");
                for _ in 0..failures {
                    let _ =
                        entry.observe(&s2, AttemptOutcome::Failure, Duration::from_millis(10), now);
                }
            }
            assert_eq!(
                sel.peek_active_strategy(&key, &list, now),
                None,
                "all quarantined returns None"
            );
        }
        assert_eq!(
            Controller::peek_strategy(&controller, Some(&domain), ip, now),
            None
        );

        // 7. Read-only guarantees: last_now, override_flows, status_generation untouched.
        assert_eq!(
            *controller.last_now.lock().expect("last_now lock"),
            before_last_now
        );
        assert_eq!(
            controller
                .override_flows
                .lock()
                .expect("override_flows lock")
                .len(),
            before_override_flows
        );
        assert_eq!(
            controller
                .selector
                .lock()
                .expect("selector lock")
                .status_generation(),
            before_gen
        );
    }

    #[test]
    fn verdict_label_maps_dpi_redirect() {
        assert_eq!(
            super::verdict_label(Verdict::DpiRedirect),
            super::DPI_REDIRECT_LABEL
        );
    }

    #[test]
    fn network_changed_clears_plan_wide_failures() {
        let policy = SelectionPolicy::default();
        let mut selector = Selector::new(policy);
        let strategy = StrategyId::new("split_test");
        let now = Duration::from_secs(10);
        for idx in 0..super::PLAN_WIDE_HOST_THRESHOLD {
            let host = RuleKey::Domain(
                DomainName::parse(&format!("host{idx}.example")).expect("valid domain"),
            );
            let ip = Ipv4Addr::new(198, 51, 100, u8::try_from(idx + 1).expect("small idx"));
            selector.note_reachable_host_failure(&host, ip, &strategy, now);
        }
        assert!(selector.is_plan_wide_penalized(&strategy));

        selector.network_changed();
        assert!(!selector.is_plan_wide_penalized(&strategy));
    }

    #[test]
    fn selection_status_exposes_name_source_from_evidence() {
        let policy = SelectionPolicy::default();
        let mut selector = Selector::new(policy);
        let domain = DomainName::parse("example.com").expect("valid domain");
        let key = RuleKey::domain(domain.clone());
        let strategy = StrategyId::new("split_test");
        let now = Duration::from_secs(10);

        selector.ensure_domain(&domain, &[strategy], now);
        let initial = selector.selection_status(false);
        assert_eq!(initial.domains.len(), 1);
        assert_eq!(initial.domains[0].name_source, None);

        assert!(selector.note_evidence(&key, crate::ClassificationEvidence::TlsSni));
        assert!(!selector.note_evidence(&key, crate::ClassificationEvidence::TlsSni));
        let after_sni = selector.selection_status(false);
        assert_eq!(after_sni.domains[0].name_source, Some("tls_sni"));

        assert!(selector.note_evidence(&key, crate::ClassificationEvidence::HttpHost));
        let after_http = selector.selection_status(false);
        assert_eq!(after_http.domains[0].name_source, Some("http_host"));
    }
}
