//! Состояние одного домена: текущая стратегия, оценки, breaker и бюджет.
//!
//! Смена стратегии фиксируется в одном счётчике, но правила у путей разные.
//! Адаптивный путь требует устойчивого преимущества кандидата: он должен быть
//! доказан минимум по числу наблюдений, превышать текущую стратегию больше
//! чем на порог hysteresis, выдержать minimum dwell time и уложиться в часовой
//! бюджет переключений. Пассивный failover (по умолчанию включён через
//! `[learning]`; kill-switch — явный `[limits] passive_failover = false`) при
//! выключенном auto_switch переключает домен на первого здорового кандидата,
//! когда breaker текущей стратегии открыт серией handshake-отказов: без
//! оценок, samples, hysteresis и dwell, только с бюджетом переключений и
//! cooldown breaker'а.
//!
//! Модуль ничего не знает о пакетах и потоках: время и исходы приходят
//! параметрами, поэтому поведение детерминировано.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_model::{Decision, DomainName, StrategyId};

use crate::breaker::{Breaker, BreakerConfig, CircuitBreaker, ProbeBudget, SwitchBudget};
use crate::classify::ClassificationEvidence;
use crate::learned::RankObservation;

/// Максимум записей банов на один домен (адрес × стратегия).
pub const VERDICT_BAN_CAPACITY: usize = 64;

/// Окно одного эпизода пассивного failover.
///
/// Внутри окна домену разрешена только одна смена: успех текущей стратегии
/// закрывает эпизод раньше, а окно не даёт перебирать кандидатов по кругу на
/// одной серии отказов.
pub const PASSIVE_EPISODE_WINDOW: Duration = Duration::from_secs(600);

/// Минимальное превосходство скорости альтернативы для `auto_upgrade` (1.3×).
pub const AUTO_UPGRADE_RATIO: f64 = 1.3;

/// Cooldown между последовательными `auto_upgrade` переходами.
pub const AUTO_UPGRADE_COOLDOWN: Duration = Duration::from_secs(60);

/// Защита свежего успеха от мгновенного переключения или штрафа.
pub const SUCCESS_GUARD: Duration = Duration::from_secs(12);

/// Лимит проб за один цикл свипа после первого полного свипа нового хоста.
pub const SWEEP_CAP: u32 = 4;

/// Начальный backoff после исчерпания цикла свипа.
pub const SWEEP_BACKOFF_INITIAL: Duration = Duration::from_secs(120);

/// Максимальный backoff между циклами свипа.
pub const SWEEP_BACKOFF_MAX: Duration = Duration::from_secs(1_800);

/// Состояние анти-флаппинг свипа для одного хоста.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SweepState {
    /// Выполнен ли уже единственный полный свип нового хоста.
    full_sweep_used: bool,
    /// Число проб, выполненных в текущем цикле свипа.
    probes_in_cycle: u32,
    /// Текущая длительность backoff (120 -> 240 -> 480 -> 960 -> 1800 s).
    current_backoff: Duration,
    /// Момент окончания текущего backoff.
    backoff_until: Option<Duration>,
}

impl Default for SweepState {
    fn default() -> Self {
        Self {
            full_sweep_used: false,
            probes_in_cycle: 0,
            current_backoff: SWEEP_BACKOFF_INITIAL,
            backoff_until: None,
        }
    }
}

impl SweepState {
    fn allows_probe(&self, now: Duration) -> bool {
        self.backoff_until.is_none_or(|until| now >= until)
    }

    fn backoff_remaining(&self, now: Duration) -> Option<Duration> {
        let until = self.backoff_until?;
        (now < until).then(|| until.saturating_sub(now))
    }

    fn record_probe(&mut self, total_candidates: usize, now: Duration) {
        if let Some(until) = self.backoff_until {
            if now >= until {
                self.backoff_until = None;
                self.probes_in_cycle = 0;
            }
        }
        let limit = if self.full_sweep_used {
            SWEEP_CAP
        } else {
            u32::try_from(total_candidates.max(1)).unwrap_or(u32::MAX)
        };
        self.probes_in_cycle = self.probes_in_cycle.saturating_add(1);
        if self.probes_in_cycle >= limit {
            self.full_sweep_used = true;
            self.probes_in_cycle = 0;
            let delay = self.current_backoff.min(SWEEP_BACKOFF_MAX);
            self.backoff_until = Some(now.saturating_add(delay));
            self.current_backoff = self
                .current_backoff
                .saturating_mul(2)
                .min(SWEEP_BACKOFF_MAX);
        }
    }

    fn reset_on_success(&mut self) {
        self.probes_in_cycle = 0;
        self.current_backoff = SWEEP_BACKOFF_INITIAL;
        self.backoff_until = None;
    }
}

/// Сохранённый ранг, который заполняет пустую оценку стратегии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RankPrior {
    /// Учтённые попытки.
    pub attempts: u64,
    /// Успешные попытки.
    pub successes: u64,
    /// Монотонное время последнего свидетельства.
    pub evidence_at: Duration,
    /// Настенное время свидетельства из файла, если приор пришёл оттуда.
    pub evidence_wall_ms: Option<u64>,
}
use crate::rules::RuleKey;
use crate::scoring::{AttemptOutcome, StrategyScore};
use crate::selection::{ProbeOutcome, SelectionPolicy, StrategySelection, SwitchReason};
use crate::traits::ProbeToken;

/// Проба, которой владеет конкретный поток.
///
/// Selector хранит оба дедлайна в pin и освобождает только ту пробу, которую
/// выдал сам: иначе позднее завершение старого потока снимало бы токен новой
/// пробы, выданной после cooldown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbeOwnership {
    /// Конкретный токен доменной пробы (generation + deadline).
    pub(crate) token: ProbeToken,
    /// Токен half-open пробы breaker'а, если он был выдан.
    pub(crate) breaker: Option<Duration>,
}

impl ProbeOwnership {
    /// Возвращает публичный токен для FlowProbeOwnership.
    pub(crate) const fn token(self) -> ProbeToken {
        self.token
    }
}

/// Причина, по которой shadow-выбор показал бы смену стратегии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WouldSwitchReason {
    /// Текущая стратегия забанена негативным вердиктом.
    Verdict,
    /// Breaker текущей стратегии открыт.
    Breaker,
}

impl WouldSwitchReason {
    /// Возвращает машинное имя для status/JSON.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Verdict => "verdict",
            Self::Breaker => "breaker",
        }
    }
}

/// Причина удержания текущей стратегии без shadow-переключения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchHoldReason {
    /// Shadow-режим отключён в политике.
    ShadowDisabled,
    /// IP-адрес заблокирован общим вердиктом.
    IpBlocked,
    /// Текущая стратегия не забанена вердиктом и её breaker не открыт.
    CurrentHealthy,
    /// Пассивная смена уже израсходована в текущем окне эпизода.
    PassiveEpisodeSpent,
    /// Нет доступных альтернативных кандидатов без бана/открытого breaker'а.
    AllAlternativesBlocked,
    /// Действует minimum dwell time после последней смены.
    DwellActive {
        /// Оставшееся время dwell в целых секундах.
        remaining_secs: u64,
    },
    /// Исчерпан часовой бюджет переключений.
    SwitchBudgetExhausted,
}

impl SwitchHoldReason {
    /// Возвращает машинное имя причины для status/JSON.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ShadowDisabled => "shadow_disabled",
            Self::IpBlocked => "ip_blocked",
            Self::CurrentHealthy => "current_healthy",
            Self::PassiveEpisodeSpent => "passive_episode_spent",
            Self::AllAlternativesBlocked => "all_alternatives_blocked",
            Self::DwellActive { .. } => "dwell_active",
            Self::SwitchBudgetExhausted => "switch_budget_exhausted",
        }
    }

    /// Возвращает остаток времени в секундах, когда причина ограничена таймером.
    #[must_use]
    pub const fn remaining_secs(self) -> Option<u64> {
        match self {
            Self::DwellActive { remaining_secs } => Some(remaining_secs),
            Self::ShadowDisabled
            | Self::IpBlocked
            | Self::CurrentHealthy
            | Self::PassiveEpisodeSpent
            | Self::AllAlternativesBlocked
            | Self::SwitchBudgetExhausted => None,
        }
    }
}

/// Что произошло бы при реальной смене стратегии.
///
/// Это только измерение: бюджет не расходуется, текущая стратегия не
/// меняется, решение по пакетам остаётся прежним. Score-driven преимущество
/// сюда не входит: P2 измеряет лишь failover из-за вердикта или breaker'а.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WouldSwitch {
    /// Кандидат, которого выбрал бы реальный failover (порядок конфига).
    pub candidate: StrategyId,
    /// Что именно заблокировало текущую стратегию.
    pub reason: WouldSwitchReason,
    /// Метка свидетельства: вид вердикта или "breaker".
    pub evidence: &'static str,
    /// Остаток бюджета переключений в момент решения.
    pub budget_remaining: u32,
    /// Момент расчёта.
    pub at: Duration,
}

/// Состояние выбора стратегии для одного домена.
///
/// Оценки хранятся для всех кандидатов, включая неактивных: после смены
/// стратегии история не теряется, поэтому стратегия может вернуться, когда
/// снова станет лучше.
#[derive(Clone, Debug, PartialEq)]
pub struct DomainState {
    key: RuleKey,
    current: Option<StrategyId>,
    scores: BTreeMap<StrategyId, StrategyScore>,
    last_switch: Duration,
    last_switch_reason: Option<SwitchReason>,
    last_probe: Duration,
    budget: SwitchBudget,
    probe_budget: ProbeBudget,
    last_probe_outcome: ProbeOutcome,
    breaker_config: BreakerConfig,
    breakers: BTreeMap<StrategyId, Breaker>,
    probe_deadlines: BTreeMap<StrategyId, ProbeToken>,
    /// Наибольшая генерация пробы, по которой уже вынесен вердикт (expiry или
    /// явный исход). Поздний исход со старой генерацией не учитывается breaker'ом.
    settled_probes: BTreeMap<StrategyId, u64>,
    next_probe_generation: u64,
    /// Баны стратегий негативными вердиктами: IP → стратегия → до какого
    /// момента и метка. IP входит в ключ: вердикт наблюдён на конкретном
    /// адресе и не должен глушить кандидата на других адресах. Двухуровневая
    /// карта позволяет искать без клонирования StrategyId на горячем пути.
    verdict_bans: BTreeMap<Ipv4Addr, BTreeMap<StrategyId, (Duration, &'static str)>>,
    /// Кандидаты правила в порядке конфигурации: нужны для пересчёта
    /// shadow-решения без нового decide.
    candidates: Vec<StrategyId>,
    /// Адрес последнего решения: бан привязан к адресу, и пересчёт статуса
    /// без нового decide должен использовать тот же адрес.
    last_ip: Option<Ipv4Addr>,
    /// Последний shadow-расчёт смены; на решение не влияет.
    pub would_switch: Option<WouldSwitch>,
    /// Момент последней пассивной смены в текущем эпизоде отказов.
    passive_switch_at: Option<Duration>,
    /// Последний измеренный goodput (байт/с) по стратегии.
    last_rates: BTreeMap<StrategyId, u64>,
    /// Момент последнего `auto_upgrade`.
    last_upgrade_at: Option<Duration>,
    /// Момент последнего свежего успеха текущей стратегии (для `success_guard`).
    last_success_at: Option<Duration>,
    /// Состояние свипа и экспоненциального backoff.
    sweep: SweepState,
    /// Последнее доказательство классификации домена.
    last_evidence: Option<ClassificationEvidence>,
    last_seen: Duration,
    switches: u64,
}

impl DomainState {
    /// Создаёт состояние домена и выбирает первого кандидата как исходного.
    ///
    /// Исходная стратегия не расходует бюджет переключений: это начальное
    /// состояние, а не смена. Пустой список кандидатов оставляет домен в Direct.
    #[must_use]
    pub fn new(
        key: RuleKey,
        candidates: &[StrategyId],
        policy: SelectionPolicy,
        now: Duration,
    ) -> Self {
        let current = candidates.first().cloned();
        let mut scores = BTreeMap::new();
        let mut breakers = BTreeMap::new();
        for candidate in candidates {
            scores.insert(candidate.clone(), StrategyScore::new());
            breakers.insert(candidate.clone(), Breaker::new(policy.breaker));
        }

        Self {
            key,
            current,
            scores,
            last_switch: now,
            last_switch_reason: None,
            last_probe: now,
            budget: SwitchBudget::new(
                policy.max_switches_per_domain_per_hour,
                policy.switch_window,
            ),
            probe_budget: ProbeBudget::new(
                policy.max_probes_per_domain_per_hour,
                policy.switch_window,
            ),
            last_probe_outcome: ProbeOutcome::None,
            breaker_config: policy.breaker,
            breakers,
            probe_deadlines: BTreeMap::new(),
            settled_probes: BTreeMap::new(),
            next_probe_generation: 0,
            verdict_bans: BTreeMap::new(),
            candidates: candidates.to_vec(),
            last_ip: None,
            would_switch: None,
            passive_switch_at: None,
            last_rates: BTreeMap::new(),
            last_upgrade_at: None,
            last_success_at: None,
            sweep: SweepState::default(),
            last_evidence: None,
            last_seen: now,
            switches: 0,
        }
    }

    /// Применяет новые пороги, сохраняя историю, состояние и текущую стратегию.
    ///
    /// Breaker state, записанные отказы, пробы и switches не сбрасываются:
    /// config apply меняет только конфигурацию. Новые пороги начинают
    /// действовать при следующих наблюдениях и чтениях бюджета.
    pub(crate) fn set_policy(&mut self, policy: SelectionPolicy) {
        self.breaker_config = policy.breaker;
        self.budget.set_config(
            policy.max_switches_per_domain_per_hour,
            policy.switch_window,
        );
        self.probe_budget
            .set_config(policy.max_probes_per_domain_per_hour, policy.switch_window);
        for breaker in self.breakers.values_mut() {
            breaker.set_config(policy.breaker);
        }
    }

    /// Отмечает активность домена для TTL-эвикции.
    pub(crate) fn touch(&mut self, now: Duration) {
        self.last_seen = now;
    }

    /// Возвращает время последней активности домена.
    #[must_use]
    pub const fn last_seen(&self) -> Duration {
        self.last_seen
    }

    /// Возвращает число настоящих смен текущей стратегии.
    ///
    /// Считается каждый зафиксированный переход, который действительно меняет
    /// `current`: и адаптивное решение, и пассивный failover (включён по
    /// умолчанию через `[learning]`, kill-switch — явный
    /// `[limits] passive_failover = false`). Начальный выбор стратегии и
    /// починка списка кандидатов после смены конфигурации сюда не входят: это
    /// не switch.
    #[must_use]
    pub const fn switches(&self) -> u64 {
        self.switches
    }

    /// Возвращает ключ, которому принадлежит состояние.
    ///
    /// [`RuleKey::Domain`] — обычный домен, [`RuleKey::Ipv4`] — IPv4-правило.
    #[must_use]
    pub const fn key(&self) -> &RuleKey {
        &self.key
    }

    /// Возвращает домен для доменного ключа; для IPv4-ключа — None.
    #[must_use]
    pub fn domain(&self) -> Option<&DomainName> {
        self.key.as_domain()
    }

    /// Возвращает текущую стратегию, если она выбрана.
    #[must_use]
    pub fn current(&self) -> Option<&StrategyId> {
        self.current.as_ref()
    }

    /// Возвращает оценку стратегии.
    ///
    /// Для кандидата без наблюдений возвращается пустая оценка, а не None:
    /// запись создаётся вместе с кандидатом.
    #[must_use]
    pub fn score(&self, strategy: &StrategyId) -> Option<&StrategyScore> {
        self.scores.get(strategy)
    }

    /// Возвращает breaker конкретной стратегии.
    #[must_use]
    pub fn breaker(&self, strategy: &StrategyId) -> Option<&Breaker> {
        self.breakers.get(strategy)
    }

    /// Возвращает бюджет переключений домена.
    #[must_use]
    pub const fn switch_budget(&self) -> &SwitchBudget {
        &self.budget
    }

    /// Возвращает остаток minimum dwell time в целых секундах.
    #[must_use]
    pub fn dwell_remaining_secs(&self, policy: &SelectionPolicy, now: Duration) -> u64 {
        policy
            .min_dwell
            .saturating_sub(now.saturating_sub(self.last_switch))
            .as_secs()
    }

    /// Возвращает бюджет проб домена.
    #[must_use]
    pub const fn probe_budget(&self) -> &ProbeBudget {
        &self.probe_budget
    }

    /// Возвращает число проб, израсходованных в текущем окне.
    #[must_use]
    pub fn probe_attempts(&self, now: Duration) -> u32 {
        self.probe_budget.count(now)
    }

    /// Возвращает остаток проб в текущем окне.
    #[must_use]
    pub fn probe_budget_remaining(&self, now: Duration) -> u32 {
        self.probe_budget.remaining(now)
    }

    /// Возвращает исход последней учтённой доменной пробы.
    ///
    /// None означает, что доменная проба ещё не дала вердикта: отменённая или
    /// всё ещё ожидающая исхода проба не является ни успехом, ни отказом.
    #[must_use]
    pub const fn last_probe_outcome(&self) -> ProbeOutcome {
        self.last_probe_outcome
    }

    /// Записывает вердикт пробы, уже признанный owned-путём единственным.
    pub(crate) fn set_last_probe_outcome(&mut self, outcome: ProbeOutcome) {
        self.last_probe_outcome = outcome;
    }

    /// Возвращает стратегии, заблокированные breaker'ом, и остаток cooldown.
    ///
    /// Это read-only проекция состояния breaker'а: отдельного карантинного
    /// дедлайна нет, и снять блокировку может только сам breaker. Порядок
    /// детерминирован (BTreeMap по StrategyId).
    #[must_use]
    pub fn quarantined(&self, now: Duration) -> Vec<(StrategyId, Duration)> {
        let mut quarantined = Vec::new();
        for (strategy, breaker) in &self.breakers {
            if let CircuitBreaker::Open(until) = breaker.state() {
                let remaining = until.saturating_sub(now);
                if !remaining.is_zero() {
                    quarantined.push((strategy.clone(), remaining));
                }
            }
        }
        quarantined
    }

    /// Возвращает ближайший момент, когда time-derived status поля изменятся.
    ///
    /// Это не новое состояние, а расписание для status generation: карантин
    /// убывает по секундам до cooldown deadline, а запись бюджета проб
    /// покидает rolling-окно по времени. Selector сверяет расписание на
    /// решениях и исходах, поэтому снимок не замерзает, но и не копируется на
    /// каждом пакете.
    pub(crate) fn next_status_event(&self, now: Duration) -> Option<Duration> {
        let mut next = self.probe_budget.next_expiry(now);
        // Истечение бана меняет would-switch, поэтому это тоже status-событие.
        // Тикать каждую секунду не нужно: бановый deadline не отображается
        // посекундно, достаточно одного события в момент истечения.
        if let Some(deadline) = self.next_ban_deadline(now) {
            next = Some(next.map_or(deadline, |current| current.min(deadline)));
        }
        for breaker in self.breakers.values() {
            if let CircuitBreaker::Open(until) = breaker.state() {
                if until > now {
                    // Remaining seconds are rendered with as_secs(): tick once
                    // per second, and land exactly on the cooldown deadline.
                    let tick = now.saturating_add(Duration::from_secs(1)).min(until);
                    next = Some(next.map_or(tick, |current| current.min(tick)));
                }
            }
        }
        next
    }

    /// Возвращает момент последней смены стратегии.
    #[must_use]
    pub const fn last_switch(&self) -> Duration {
        self.last_switch
    }

    /// Возвращает причину последней настоящей смены стратегии.
    ///
    /// None означает, что адаптивных смен ещё не было: начальный кандидат и
    /// починка списка после config apply сменой не считаются.
    #[must_use]
    pub const fn last_switch_reason(&self) -> Option<SwitchReason> {
        self.last_switch_reason
    }

    /// Возвращает последнее доказательство классификации домена.
    #[must_use]
    pub const fn last_evidence(&self) -> Option<ClassificationEvidence> {
        self.last_evidence
    }

    /// Запоминает доказательство классификации домена.
    ///
    /// Возвращает `true`, если значение изменилось.
    pub fn note_evidence(&mut self, evidence: ClassificationEvidence) -> bool {
        if self.last_evidence == Some(evidence) {
            return false;
        }
        self.last_evidence = Some(evidence);
        true
    }

    /// Возвращает true, когда breaker запрещает указанную стратегию.
    #[must_use]
    pub fn strategy_blocked(&self, strategy: &StrategyId, now: Duration) -> bool {
        self.breakers
            .get(strategy)
            .is_some_and(|breaker| breaker.state().blocks(now))
    }

    /// Запоминает негативный вердикт стратегии для shadow-выбора.
    ///
    /// Учитываются только известные кандидаты: вердикт чужой стратегии не
    /// создаёт запись и не влияет на выбор. Истёкшие баны удаляются при каждом
    /// вызове, поэтому карта не растёт от старых вердиктов.
    pub fn note_verdict_ban(
        &mut self,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        kind: &'static str,
        until: Duration,
        now: Duration,
    ) {
        self.verdict_bans.retain(|_, bans| {
            bans.retain(|_, (deadline, _)| *deadline > now);
            !bans.is_empty()
        });
        if until <= now {
            return;
        }
        if !self.scores.contains_key(strategy) && self.current.as_ref() != Some(strategy) {
            return;
        }
        // Ограниченная карта: длинный хвост адресов одного хоста не растёт.
        while self.verdict_ban_count() >= VERDICT_BAN_CAPACITY {
            self.evict_oldest_ban();
        }
        self.verdict_bans
            .entry(ip)
            .or_default()
            .insert(strategy.clone(), (until, kind));
    }

    /// Число записей банов по всем адресам.
    fn verdict_ban_count(&self) -> usize {
        self.verdict_bans.values().map(BTreeMap::len).sum()
    }

    /// Удаляет бан с ближайшим deadline.
    fn evict_oldest_ban(&mut self) {
        let victim = self
            .verdict_bans
            .iter()
            .flat_map(|(ip, bans)| {
                bans.iter()
                    .map(move |(strategy, (until, _))| (*ip, strategy.clone(), *until))
            })
            .min_by_key(|(_, _, until)| *until)
            .map(|(ip, strategy, _)| (ip, strategy));
        if let Some((ip, strategy)) = victim {
            if let Some(bans) = self.verdict_bans.get_mut(&ip) {
                bans.remove(&strategy);
                if bans.is_empty() {
                    self.verdict_bans.remove(&ip);
                }
            }
        }
    }

    /// Ближайший момент истечения бана.
    pub(crate) fn next_ban_deadline(&self, now: Duration) -> Option<Duration> {
        self.verdict_bans
            .values()
            .flat_map(|bans| bans.values())
            .map(|(until, _)| *until)
            .filter(|until| *until > now)
            .min()
    }

    /// Возвращает true, когда стратегия забанена вердиктом на этом адресе.
    fn verdict_banned(&self, ip: Option<Ipv4Addr>, strategy: &StrategyId, now: Duration) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        self.verdict_bans
            .get(&ip)
            .and_then(|bans| bans.get(strategy))
            .is_some_and(|(until, _)| *until > now)
    }

    /// Кандидаты правила в порядке конфигурации.
    #[must_use]
    pub fn candidates(&self) -> &[StrategyId] {
        &self.candidates
    }

    /// Отдаёт наблюдения оценок для персистентности ранга.
    ///
    /// Read-only: пустые оценки не попадают, порядок детерминирован
    /// BTreeMap стратегий. Для доменного ключа адрес — 0.0.0.0: оценка
    /// домена не привязана к одному адресу.
    pub(crate) fn rank_observations(&self, rule: &RuleKey, out: &mut Vec<RankObservation>) {
        let ip = rule.as_ipv4().unwrap_or(Ipv4Addr::UNSPECIFIED);
        for (strategy, score) in &self.scores {
            if score.attempts() == 0 {
                continue;
            }
            out.push(RankObservation {
                rule: rule.clone(),
                ip,
                strategy: strategy.clone(),
                attempts: u32::try_from(score.attempts()).unwrap_or(u32::MAX),
                successes: u32::try_from(score.successes()).unwrap_or(u32::MAX),
                last_seen: score.evidence_at(),
                last_seen_wall_ms: score.evidence_wall_ms(),
            });
        }
    }

    /// Заполняет пустую оценку сохранённым рангом.
    ///
    /// Это не вердикт: breaker, бюджет, текущая стратегия и баны не меняются.
    /// Стратегия обязана быть кандидатом, её оценка и breaker обязаны быть
    /// пустыми. Бан привязан к адресу: для IPv4-правила проверяется его
    /// собственный адрес, а доменный ранг (0.0.0.0) баном одного адреса не
    /// глушится — иначе один CDN-IP стирал бы ранг хоста целиком.
    pub fn seed_prior(
        &mut self,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        prior: RankPrior,
        now: Duration,
    ) -> bool {
        let RankPrior {
            attempts,
            successes,
            evidence_at,
            evidence_wall_ms,
        } = prior;
        if attempts == 0 || !self.candidates.contains(strategy) {
            return false;
        }
        if self
            .scores
            .get(strategy)
            .is_none_or(|score| score.attempts() > 0)
        {
            return false;
        }
        // Доменный ранг (0.0.0.0) не адресный: бан одного CDN-адреса не
        // должен стирать ранг хоста на всех остальных. Для IPv4-правила бан
        // проверяется на его собственном адресе.
        let banned = if ip.is_unspecified() {
            false
        } else {
            self.verdict_banned(Some(ip), strategy, now)
        };
        if banned {
            return false;
        }
        let Some(breaker) = self.breakers.get(strategy) else {
            return false;
        };
        if breaker.state() != CircuitBreaker::Closed
            || breaker.probe_deadline().is_some()
            || breaker.failures_in_window(now) > 0
        {
            return false;
        }
        if let Some(score) = self.scores.get_mut(strategy) {
            score.seed(attempts, successes, now, evidence_at, evidence_wall_ms);
            true
        } else {
            false
        }
    }

    /// Запоминает адрес решения для пересчёта shadow-проекции.
    pub(crate) fn set_last_ip(&mut self, ip: Option<Ipv4Addr>) {
        self.last_ip = ip;
    }

    /// Адрес последнего решения.
    pub(crate) const fn last_ip(&self) -> Option<Ipv4Addr> {
        self.last_ip
    }

    /// Запоминает пассивную смену: один эпизод — не больше одной смены.
    fn note_passive_switch(&mut self, now: Duration) {
        self.passive_switch_at = Some(now);
    }

    /// Сбрасывает эпизод пассивного failover после успеха текущей стратегии.
    /// Фиксирует свежий успех текущей стратегии для `success_guard` и сбрасывает backoff свипа.
    fn note_current_success_at(&mut self, strategy: &StrategyId, now: Duration) {
        self.sweep.reset_on_success();
        if self.current.as_ref() == Some(strategy) {
            self.passive_switch_at = None;
            self.last_success_at = Some(self.last_success_at.map_or(now, |prev| prev.max(now)));
        }
    }

    /// Возвращает `true`, пока активна защита свежего успеха (`success_guard = 12 s`).
    #[must_use]
    pub fn success_guard_active(&self, now: Duration) -> bool {
        self.last_success_at
            .is_some_and(|at| now.saturating_sub(at) < SUCCESS_GUARD)
    }

    /// Запоминает последнюю измеренную скорость goodput (байт/с) стратегии.
    pub fn record_goodput(&mut self, strategy: &StrategyId, bps: u64, now: Duration) {
        self.last_rates.insert(strategy.clone(), bps);
        self.touch(now);
    }

    /// Возвращает последний измеренный goodput (байт/с) стратегии.
    #[must_use]
    pub fn last_rate(&self, strategy: &StrategyId) -> Option<u64> {
        self.last_rates.get(strategy).copied()
    }

    /// Выполняет `auto_upgrade` на альтернативу быстрее в `>= 1.3×` с cooldown `60 s`.
    ///
    /// Работает **строго** при `auto_switch == true`.
    pub fn maybe_auto_upgrade(
        &mut self,
        candidates: &[StrategyId],
        auto_switch: bool,
        now: Duration,
    ) -> Option<StrategyId> {
        if !auto_switch {
            return None;
        }
        if self.success_guard_active(now) {
            return None;
        }
        if self
            .last_upgrade_at
            .is_some_and(|at| now.saturating_sub(at) < AUTO_UPGRADE_COOLDOWN)
        {
            return None;
        }
        if !self.budget.allows(now) {
            return None;
        }
        let current = self.current.clone()?;
        let current_rate = *self.last_rates.get(&current)?;
        if current_rate == 0 {
            return None;
        }
        let ip = self.last_ip;
        let threshold_rhs = u128::from(current_rate) * 13;

        let mut best: Option<(StrategyId, u64)> = None;
        for candidate in candidates {
            let is_closed = self
                .breakers
                .get(candidate)
                .is_some_and(|breaker| breaker.state() == CircuitBreaker::Closed);
            if candidate == &current
                || !is_closed
                || !self.strategy_ready(candidate, now)
                || self.verdict_banned(ip, candidate, now)
            {
                continue;
            }
            let Some(&alt_rate) = self.last_rates.get(candidate) else {
                continue;
            };
            if u128::from(alt_rate) * 10 >= threshold_rhs {
                let replace = best.as_ref().is_none_or(|(best_id, best_rate)| {
                    alt_rate.cmp(best_rate).then_with(|| best_id.cmp(candidate))
                        == std::cmp::Ordering::Greater
                });
                if replace {
                    best = Some((candidate.clone(), alt_rate));
                }
            }
        }

        let (chosen, _) = best?;
        if !self.budget.record(now) {
            return None;
        }
        self.current = Some(chosen.clone());
        self.switches = self.switches.saturating_add(1);
        self.last_switch = now;
        self.last_upgrade_at = Some(now);
        self.last_switch_reason = Some(SwitchReason::SustainedAdvantage);
        self.would_switch = None;
        self.passive_switch_at = None;
        self.touch(now);
        Some(chosen)
    }

    /// Обрабатывает `own_collapse` goodput: decisive-переход на альтернативу с лучшим `last_rate`.
    pub fn handle_goodput_collapse(
        &mut self,
        candidates: &[StrategyId],
        current_bps: u64,
        now: Duration,
    ) -> Option<StrategyId> {
        if self.success_guard_active(now) || !self.budget.allows(now) {
            return None;
        }
        let current = self.current.clone()?;
        let ip = self.last_ip;

        let mut best_rated: Option<(StrategyId, u64)> = None;
        let mut first_unrated: Option<StrategyId> = None;
        for candidate in candidates {
            if candidate == &current
                || !self.strategy_ready(candidate, now)
                || self.verdict_banned(ip, candidate, now)
            {
                continue;
            }
            if let Some(&alt_rate) = self.last_rates.get(candidate) {
                if alt_rate > current_bps {
                    let replace = best_rated.as_ref().is_none_or(|(best_id, best_rate)| {
                        alt_rate.cmp(best_rate).then_with(|| best_id.cmp(candidate))
                            == std::cmp::Ordering::Greater
                    });
                    if replace {
                        best_rated = Some((candidate.clone(), alt_rate));
                    }
                }
            } else if first_unrated.is_none() {
                first_unrated = Some(candidate.clone());
            }
        }

        let chosen = best_rated.map(|(id, _)| id).or(first_unrated)?;
        if !self.budget.record(now) {
            return None;
        }
        self.current = Some(chosen.clone());
        self.switches = self.switches.saturating_add(1);
        self.last_switch = now;
        self.last_switch_reason = Some(SwitchReason::BreakerRecovery);
        self.would_switch = None;
        self.passive_switch_at = None;
        self.touch(now);
        Some(chosen)
    }

    /// Возвращает `true`, если свип разрешает очередную пробу в момент `now`.
    #[must_use]
    pub fn sweep_allows_probe(&self, now: Duration) -> bool {
        self.sweep.allows_probe(now)
    }

    /// Регистрирует пробу в текущем цикле свипа.
    ///
    /// Новый хост получает `1` полный свип (`total_candidates` проб), затем
    /// включается `sweep_cap = 4` и экспоненциальный backoff `120 -> 1800 s`.
    pub fn record_sweep_probe(&mut self, total_candidates: usize, now: Duration) {
        self.sweep.record_probe(total_candidates, now);
    }

    /// Сбрасывает backoff свипа после подтверждённого успеха.
    pub fn reset_sweep_backoff(&mut self) {
        self.sweep.reset_on_success();
    }

    /// Возвращает остаток backoff свипа, если он активен.
    #[must_use]
    pub fn sweep_backoff_remaining(&self, now: Duration) -> Option<Duration> {
        self.sweep.backoff_remaining(now)
    }

    /// Возвращает true, когда в текущем эпизоде смена уже была.
    ///
    /// Эпизод заканчивается успехом текущей стратегии или окном
    /// PASSIVE_EPISODE_WINDOW: за это время домен не должен циклически
    /// перебирать кандидатов на одной серии отказов.
    fn passive_episode_spent(&self, now: Duration) -> bool {
        self.passive_switch_at
            .is_some_and(|at| now.saturating_sub(at) < PASSIVE_EPISODE_WINDOW)
    }

    /// Пересчитывает shadow-решение без нового decide.
    ///
    /// Нужен на пути бана: иначе изменение would-switch не попадало бы в
    /// status до следующего handshake.
    pub fn refresh_would_switch(
        &mut self,
        policy: &SelectionPolicy,
        ip: Option<Ipv4Addr>,
        ip_blocked: bool,
        now: Duration,
    ) {
        let candidates = self.candidates.clone();
        self.would_switch = self.would_switch(&candidates, policy, ip, ip_blocked, now);
    }

    /// Считает, что сделала бы реальная смена из-за вердикта или breaker'а.
    ///
    /// None, когда shadow выключен, текущая стратегия не заблокирована или
    /// смену всё равно нельзя было бы применить (dwell или бюджет). Кандидат
    /// берётся в порядке конфигурации: первый не текущий, не забаненный и с
    /// незаблокированным breaker'ом. Метод ничего не меняет: ни current, ни
    /// бюджет.
    #[must_use]
    pub fn would_switch(
        &self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        ip: Option<Ipv4Addr>,
        ip_blocked: bool,
        now: Duration,
    ) -> Option<WouldSwitch> {
        self.evaluate_switch(candidates, policy, ip, ip_blocked, now)
            .0
    }

    /// Возвращает причину удержания текущей стратегии по той же логике, что и
    /// [`DomainState::would_switch`].
    ///
    /// Метод read-only: не меняет текущую стратегию, бюджет и счётчики.
    #[must_use]
    pub fn switch_hold_reason(
        &self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        ip: Option<Ipv4Addr>,
        ip_blocked: bool,
        now: Duration,
    ) -> Option<SwitchHoldReason> {
        self.evaluate_switch(candidates, policy, ip, ip_blocked, now)
            .1
    }

    fn evaluate_switch(
        &self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        ip: Option<Ipv4Addr>,
        ip_blocked: bool,
        now: Duration,
    ) -> (Option<WouldSwitch>, Option<SwitchHoldReason>) {
        if !policy.shadow {
            return (None, Some(SwitchHoldReason::ShadowDisabled));
        }
        if ip_blocked {
            // IP-вердикт (TcpFailing/Intercepted) глушит смену на всём адресе:
            // shadow не должен обещать failover там, где TCP мёртв или где
            // перехватывают сертификат.
            return (None, Some(SwitchHoldReason::IpBlocked));
        }
        let Some(current) = self.current.as_ref() else {
            return (None, None);
        };
        let verdict_block = ip
            .and_then(|ip| self.verdict_bans.get(&ip))
            .and_then(|bans| bans.get(current))
            .filter(|(until, _)| *until > now);
        let breaker_blocked = self
            .breakers
            .get(current)
            .is_some_and(|breaker| breaker.state().blocks(now));
        if verdict_block.is_none() && !breaker_blocked {
            return (None, Some(SwitchHoldReason::CurrentHealthy));
        }
        // Пассивная смена уже была в этом эпизоде: реальный путь её не
        // выполнит (неважно, из-за вердикта или breaker'а), поэтому shadow не
        // должен её обещать.
        if self.passive_episode_spent(now) {
            return (None, Some(SwitchHoldReason::PassiveEpisodeSpent));
        }
        let Some(candidate) = candidates.iter().find(|candidate| {
            let candidate: &StrategyId = candidate;
            candidate != current
                && !self.verdict_banned(ip, candidate, now)
                && self
                    .breakers
                    .get(candidate)
                    .is_none_or(|breaker| !breaker.state().blocks(now))
        }) else {
            return (None, Some(SwitchHoldReason::AllAlternativesBlocked));
        };
        if !self.dwell_elapsed(policy, now) {
            return (
                None,
                Some(SwitchHoldReason::DwellActive {
                    remaining_secs: self.dwell_remaining_secs(policy, now),
                }),
            );
        }
        if !self.budget.allows(now) {
            return (None, Some(SwitchHoldReason::SwitchBudgetExhausted));
        }
        (
            Some(WouldSwitch {
                candidate: candidate.clone(),
                reason: if verdict_block.is_some() {
                    WouldSwitchReason::Verdict
                } else {
                    WouldSwitchReason::Breaker
                },
                evidence: verdict_block.map_or("breaker", |(_, kind)| *kind),
                budget_remaining: self.budget.remaining(now),
                at: now,
            }),
            None,
        )
    }

    /// Добавляет новых кандидатов и чинит текущую стратегию после смены правил.
    ///
    /// Если текущая стратегия исчезла из списка, домен возвращается к первому
    /// кандидату. Это замена конфигурации, а не адаптивное переключение, поэтому
    /// бюджет не расходуется, но dwell time начинается заново.
    pub fn ensure_candidates(&mut self, candidates: &[StrategyId], now: Duration) {
        if candidates.is_empty() {
            return;
        }
        if self.candidates != candidates {
            self.candidates = candidates.to_vec();
            // Кандидат из прошлой конфигурации не должен оставаться в status.
            self.would_switch = None;
        }

        for candidate in candidates {
            self.scores.entry(candidate.clone()).or_default();
            self.breakers
                .entry(candidate.clone())
                .or_insert_with(|| Breaker::new(self.breaker_config));
        }

        let current_is_valid = self
            .current
            .as_ref()
            .is_some_and(|current| candidates.contains(current));

        if !current_is_valid {
            self.current = candidates.first().cloned();
            self.last_switch = now;
            // Repair after config apply is explicit policy, not a measured
            // adaptive switch: a reason from the previous generation would be
            // stale and must not be reported for the new strategy.
            self.last_switch_reason = None;
        }
    }

    /// Возвращает счётчики стратегий для status и флаг усечения.
    ///
    /// История намеренно переживает смену активной стратегии и config apply:
    /// счётчики нужны, чтобы видеть деградацию до жалобы пользователя. Ошибки
    /// доступа к метрикам здесь невозможны: это диагностическое чтение.
    #[must_use]
    pub fn strategy_metrics(&self, limit: usize) -> (Vec<StrategySelection>, bool) {
        let total = self.scores.len();
        let mut strategies = Vec::with_capacity(total.min(limit));
        for (strategy, score) in self.scores.iter().take(limit) {
            let attempts = score.attempts();
            let successes = score.successes();
            let success_ppm = (attempts > 0).then(|| {
                u32::try_from(successes.saturating_mul(1_000_000) / attempts).unwrap_or(u32::MAX)
            });
            let ttfb_micros = (attempts > 0)
                .then(|| u64::try_from(score.ewma_latency().as_micros()).unwrap_or(u64::MAX));
            strategies.push(StrategySelection {
                strategy: strategy.clone(),
                attempts,
                successes,
                success_ppm,
                ttfb_micros,
            });
        }
        let truncated = total > strategies.len();
        (strategies, truncated)
    }

    /// Учитывает исход попытки и сообщает, открылся ли breaker этим вызовом.
    ///
    /// Пока breaker открыт, успехи запоздавших потоков игнорируются: закрыть его
    /// может только half-open проба после cooldown.
    pub fn observe(
        &mut self,
        strategy: &StrategyId,
        outcome: AttemptOutcome,
        latency: Duration,
        now: Duration,
    ) -> bool {
        self.scores
            .entry(strategy.clone())
            .or_default()
            .record(outcome, latency, now);
        if let Some(token) = self.probe_deadlines.remove(strategy) {
            self.settled_probes
                .insert(strategy.clone(), token.generation);
            // Legacy-путь без токена: исход, пришедший на выданную пробу, и
            // есть её вердикт. Точный timeout различает owned-путь.
            self.last_probe_outcome = if outcome.is_success() {
                ProbeOutcome::Success
            } else {
                ProbeOutcome::Failure
            };
        }
        let changed = self.update_breaker(strategy, outcome, now);
        if outcome.is_success()
            && self
                .breakers
                .get(strategy)
                .is_some_and(|breaker| breaker.state() == CircuitBreaker::Closed)
        {
            self.note_current_success_at(strategy, now);
        }
        changed
    }

    /// Учитывает исход, связанный с конкретным токеном доменной пробы.
    ///
    /// Идемпотентность: если проба уже истекла (expire_probe записал отказ) или
    /// текущая проба новее, поздний исход обновляет только score и не трогает
    /// breaker и чужой дедлайн. Так Timeout после pin release не даёт второго
    /// breaker-failure и не удаляет новую пробу.
    ///
    /// Возвращает true, только когда этот исход и есть вердикт живой доменной
    /// пробы: поздний или чужой исход не должен перезаписывать last_probe_outcome.
    pub(crate) fn observe_owned(
        &mut self,
        strategy: &StrategyId,
        outcome: AttemptOutcome,
        latency: Duration,
        now: Duration,
        probe: Option<ProbeToken>,
    ) -> bool {
        self.scores
            .entry(strategy.clone())
            .or_default()
            .record(outcome, latency, now);
        let mut record_breaker = true;
        let mut probe_settled = false;
        if let Some(token) = probe {
            let settled_generation = self.settled_probes.get(strategy).copied().unwrap_or(0);
            match self.probe_deadlines.get(strategy).copied() {
                Some(current) if current == token => {
                    self.probe_deadlines.remove(strategy);
                    self.settled_probes
                        .insert(strategy.clone(), token.generation);
                    probe_settled = true;
                }
                Some(current) if current.generation > token.generation => {
                    // A newer probe owns the strategy; the late outcome is stale.
                    record_breaker = false;
                }
                Some(_) => {
                    record_breaker = false;
                }
                None if token.generation <= settled_generation => {
                    // Expiry already produced the single verdict.
                    record_breaker = false;
                }
                None => {
                    // Cancelled probe with an explicit outcome still settles.
                    self.settled_probes
                        .insert(strategy.clone(), token.generation);
                    probe_settled = true;
                }
            }
        }

        if record_breaker {
            let _ = self.update_breaker(strategy, outcome, now);
            // Только принятый breaker'ом успех закрывает эпизод: поздний или
            // проигнорированный исход не должен разрешать вторую смену.
            if outcome.is_success()
                && self
                    .breakers
                    .get(strategy)
                    .is_some_and(|breaker| breaker.state() == CircuitBreaker::Closed)
            {
                self.note_current_success_at(strategy, now);
            }
        }
        probe_settled
    }

    /// Учитывает handshake-исход только в breaker'е стратегии.
    ///
    /// Пассивный failover работает при выключенном auto_switch: ему нужен
    /// сигнал отказа breaker'а, но не адаптивная история. Оценки (attempts,
    /// EWMA, Wilson) и глобальный breaker не трогаются, поэтому позднее
    /// включение auto_switch не стартует с исходов, которых оно бы не видело.
    ///
    /// Возвращает true только когда состояние breaker'а реально изменилось
    /// (включая переход истёкшего Open в HalfOpen). Отказ ниже порога и
    /// повторный отказ в уже открытом breaker'е не считаются изменением:
    /// селектор не должен пересобирать и публиковать снимок доменов на каждом
    /// пассивном handshake. Карантин — проекция того же состояния, поэтому
    /// отдельного сравнения не требует.
    pub(crate) fn observe_breaker_only(
        &mut self,
        strategy: &StrategyId,
        outcome: AttemptOutcome,
        now: Duration,
    ) -> bool {
        let Some(before) = self.breakers.get(strategy).map(Breaker::state) else {
            return false;
        };
        let _ = self.update_breaker(strategy, outcome, now);
        self.touch(now);
        // Пассивный путь при выключенном auto_switch идёт сюда, поэтому
        // эпизод закрывает успех именно здесь. Успех, который breaker
        // игнорирует (Open), эпизод не закрывает.
        if outcome.is_success()
            && self
                .breakers
                .get(strategy)
                .is_some_and(|breaker| breaker.state() == CircuitBreaker::Closed)
        {
            self.note_current_success_at(strategy, now);
        }
        self.breakers
            .get(strategy)
            .is_some_and(|breaker| breaker.state() != before)
    }

    fn update_breaker(
        &mut self,
        strategy: &StrategyId,
        outcome: AttemptOutcome,
        now: Duration,
    ) -> bool {
        let breaker = self
            .breakers
            .entry(strategy.clone())
            .or_insert_with(|| Breaker::new(self.breaker_config));
        if outcome.is_success() {
            if matches!(breaker.state(), CircuitBreaker::Open(_)) {
                return false;
            }
            breaker.record_success(now);
            false
        } else {
            breaker.record_failure(now)
        }
    }

    /// Выбирает стратегию для нового потока.
    ///
    /// Apply использует текущую стратегию, Probe проверяет альтернативу или
    /// восстанавливает стратегию после cooldown. Direct означает, что ни одна
    /// стратегия сейчас не может быть safely использована.
    pub fn choose(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
    ) -> Option<StrategyId> {
        match self.choose_decision(candidates, policy, now) {
            Decision::Direct => None,
            Decision::Apply(strategy) | Decision::Probe(strategy) => Some(strategy),
            Decision::Quarantine(_) => None,
        }
    }

    /// Возвращает решение без адаптивного выбора.
    ///
    /// Используется, когда администратор выключил auto_switch: активная
    /// стратегия остаётся той, что выбрана явной политикой, а исторические
    /// оценки не могут её повысить. Breaker остаётся предохранителем: пока
    /// Open или в полёте half-open проба, решение — Direct. Это не
    /// переключение, а отказ от применения заблокированной стратегии.
    ///
    /// После истечения cooldown текущая стратегия восстанавливается: breaker
    /// готов, но адаптивная half-open проба не выдаётся, пока выключен
    /// адаптивный путь, и гарантированно закрыть её некому. Без этого
    /// Open/HalfOpen навсегда оставлял бы домен в Direct, пока status продолжает
    /// называть стратегию активной. Восстановление применяет ровно ту же
    /// стратегию, не меняет current и не расходует switch budget.
    ///
    /// `policy.passive_failover` добавляет единственное исключение: пока
    /// breaker текущей стратегии открыт, домен переходит к следующему
    /// кандидату в порядке конфигурации, чей breaker Closed; если Closed нет,
    /// последним шансом повышается HalfOpen с истёкшим cooldown (проба в
    /// пассивном режиме не выдаётся). Это не адаптация: оценки, min_samples, hysteresis и
    /// dwell не участвуют. Сигнал отказа — серия handshake-отказов, уже
    /// записанная breaker'ом, а cooldown breaker'а и switch budget остаются
    /// естественным антифлапом. HalfOpen текущей стратегии не считается
    /// отказом: cooldown истёк, и восстановление идёт прежним путём.
    pub(crate) fn stable_decision(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        ip: Option<Ipv4Addr>,
        ip_blocked: bool,
        now: Duration,
    ) -> Decision {
        let Some(current) = self.current.clone() else {
            return Decision::Direct;
        };
        let Some(breaker) = self.breakers.get_mut(&current) else {
            return Decision::Apply(current);
        };
        breaker.refresh(now);
        let recovered = breaker.state() == CircuitBreaker::HalfOpen && breaker.ready(now);
        match breaker.state() {
            CircuitBreaker::Closed => return Decision::Apply(current),
            CircuitBreaker::HalfOpen if recovered => {
                // Cooldown is over and no probe is in flight. The recovery is
                // a traffic attempt, not a proven success: the breaker stays
                // HalfOpen until real traffic closes it, so one later failure
                // reopens it instead of being masked by a synthetic success.
            }
            // A half-open strategy is not proven bad: the cooldown expired and
            // the recovery path above owns it. Only an Open breaker is a
            // failure signal strong enough for passive failover.
            CircuitBreaker::HalfOpen => return Decision::Direct,
            CircuitBreaker::Open(_) => {}
        }
        if recovered {
            // Recovery is a traffic attempt, not evidence: the episode stays
            // spent until a real success closes the breaker (or the window
            // expires). Otherwise one failure in HalfOpen would immediately
            // allow A->B->A inside the same episode.
            return Decision::Apply(current);
        }

        // IP-вердикт (TcpFailing/Intercepted) глушит и реальную пассивную
        // смену: на мёртвом или перехваченном адресе новый кандидат не поможет,
        // а бюджет смены будет потрачен.
        if policy.passive_failover && !ip_blocked {
            // Один эпизод — не больше одной смены: иначе серия отказов
            // перебирает кандидатов по кругу. Эпизод закрывает успех текущей
            // стратегии или окно PASSIVE_EPISODE_WINDOW.
            if !self.passive_episode_spent(now) {
                if let Some(candidate) = self.passive_failover_candidate(candidates, ip, now) {
                    if self.budget.allows(now) && self.budget.record(now) {
                        self.current = Some(candidate.clone());
                        self.switches = self.switches.saturating_add(1);
                        self.last_switch = now;
                        self.last_switch_reason = Some(SwitchReason::BreakerFailover);
                        self.note_passive_switch(now);
                        return Decision::Apply(candidate);
                    }
                }
            }
        }
        Decision::Direct
    }

    /// Возвращает первого кандидата, готового принять трафик вместо
    /// заблокированной текущей стратегии.
    ///
    /// Порядок — конфигурационный, без сравнения оценок: пассивный failover не
    /// выбирает лучшего, а берёт первого действительно здорового. Breaker
    /// кандидата обновляется по времени явно: истёкший Open становится
    /// HalfOpen, а истёкшая проба — снова Open. HalfOpen-кандидат без
    /// Closed-альтернативы повышается последним шансом: в пассивном режиме
    /// пробу никто не выдаёт, иначе он остался бы недоступным навсегда, а
    /// успех запишет только реальный трафик. Probe budget не расходуется.
    fn passive_failover_candidate(
        &mut self,
        candidates: &[StrategyId],
        ip: Option<Ipv4Addr>,
        now: Duration,
    ) -> Option<StrategyId> {
        let mut half_open: Option<StrategyId> = None;
        for candidate in candidates {
            if self.current.as_ref() == Some(candidate) {
                continue;
            }
            // Бан вердикта на этом адресе — сильнее «breaker Closed»:
            // стратегию нельзя выбирать, пока бан свежий.
            if self.verdict_banned(ip, candidate, now) {
                continue;
            }
            let Some(breaker) = self.breakers.get_mut(candidate) else {
                continue;
            };
            breaker.refresh(now);
            match breaker.state() {
                CircuitBreaker::Closed => return Some(candidate.clone()),
                // В пассивном режиме доменную пробу никто не выдаёт, поэтому
                // HalfOpen без восстановления оставался бы недоступным
                // навсегда. Как последний вариант кандидат восстанавливается
                // реальным трафиком; при отказе его breaker снова откроется,
                // а эпизод не даст второй смены.
                CircuitBreaker::HalfOpen if breaker.ready(now) => {
                    half_open.get_or_insert_with(|| candidate.clone());
                }
                CircuitBreaker::HalfOpen | CircuitBreaker::Open(_) => {}
            }
        }
        half_open
    }

    /// Возвращает решение вместе с режимом пробы.
    pub fn choose_decision(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
    ) -> Decision {
        if candidates.is_empty() {
            return Decision::Direct;
        }
        self.ensure_candidates(candidates, now);
        let Some(current) = self.current.clone() else {
            return Decision::Direct;
        };

        // Свежесть оценок: свидетельство неактивного кандидата старше срока
        // жизни домена считается недоказанным и будет перепроверено пробой,
        // а не использовано для немедленного переключения.
        self.expire_stale_scores(policy, now);

        // «Recovering» — только пока cooldown реально блокирует текущую
        // стратегию. Истёкший Open уже HalfOpen: там обязательна обычная
        // half-open проба и сравнение с hysteresis, иначе новый поток обходил бы
        // проверку восстановления текущей стратегии.
        let current_blocked = self
            .breakers
            .get(&current)
            .is_some_and(|breaker| breaker.state().blocks(now));
        if current_blocked {
            if let Some((best, score)) =
                self.best_eligible_candidate(candidates, policy, now, Some(&current))
            {
                if let Some(decision) = self.switch_to_candidate(best, score, policy, now, true) {
                    return decision;
                }
            }
        }

        if self.strategy_ready(&current, now) {
            // HalfOpen требует ровно одну пробу: её токен забирает
            // prepare_probe, и до исхода стратегия считается недоступной.
            if self.breaker_is_half_open(&current) {
                if self.prepare_probe(&current, policy, now, false) {
                    return Decision::Probe(current);
                }
            } else {
                if let Some(candidate) = self.exploration_candidate(candidates, policy, now) {
                    if self.prepare_probe(&candidate, policy, now, true) {
                        return Decision::Probe(candidate);
                    }
                }
                if let Some(decision) = self.best_switch_decision(candidates, policy, now) {
                    return decision;
                }
                return Decision::Apply(current);
            }
        }

        if let Some((best, score)) =
            self.best_eligible_candidate(candidates, policy, now, Some(&current))
        {
            if let Some(decision) =
                self.switch_to_candidate(best, score, policy, now, current_blocked)
            {
                return decision;
            }
        }

        for candidate in candidates {
            if candidate == &current || !self.strategy_ready(candidate, now) {
                continue;
            }
            if self.prepare_probe(candidate, policy, now, true) {
                return Decision::Probe(candidate.clone());
            }
        }
        // Distinguish "nothing is available right now" from "every candidate is
        // quarantined". Both fail open in the pipeline, but status and audit can
        // only tell them apart here. The breaker remains the source of truth:
        // this branch only projects its Open deadline.
        if let Some(remaining) = self.quarantine_remaining(candidates, now) {
            return Decision::Quarantine(remaining);
        }
        Decision::Direct
    }

    /// Возвращает остаток карантина, когда все кандидаты заблокированы.
    ///
    /// None означает, что хотя бы один кандидат не в Open: тогда Direct — это
    /// обычное отсутствие готового выбора, а не карантин всего домена.
    fn quarantine_remaining(&self, candidates: &[StrategyId], now: Duration) -> Option<Duration> {
        let mut remaining: Option<Duration> = None;
        for candidate in candidates {
            let breaker = self.breakers.get(candidate)?;
            let CircuitBreaker::Open(until) = breaker.state() else {
                return None;
            };
            let left = until.saturating_sub(now);
            if left.is_zero() {
                return None;
            }
            remaining = Some(remaining.map_or(left, |current| current.min(left)));
        }
        remaining
    }

    /// Резервирует одну half-open пробу стратегии.
    ///
    /// Токен берётся у breaker'а, а не только ставится дедлайн: иначе обход
    /// через switch_to_candidate мог бы выдать вторую одновременную пробу той
    /// же HalfOpen-стратегии. Для Closed breaker'а проба не нужна, и permits
    /// просто подтверждает работу.
    fn prepare_probe(
        &mut self,
        strategy: &StrategyId,
        policy: &SelectionPolicy,
        now: Duration,
        is_sweep: bool,
    ) -> bool {
        // Budget and sweep backoff are checked before the breaker issues a
        // half-open token: an exhausted budget must not leave a probe in flight.
        if !self.probe_budget.allows(now) || (is_sweep && !self.sweep_allows_probe(now)) {
            return false;
        }
        if self.probe_deadlines.contains_key(strategy) {
            return false;
        }
        let Some(breaker) = self.breakers.get_mut(strategy) else {
            return false;
        };
        if !breaker.permits(now) {
            return false;
        }
        if !self.probe_budget.record(now) {
            return false;
        }
        self.next_probe_generation = self.next_probe_generation.wrapping_add(1);
        self.probe_deadlines.insert(
            strategy.clone(),
            ProbeToken {
                generation: self.next_probe_generation,
                deadline: now.saturating_add(policy.breaker.probe_timeout),
            },
        );
        self.last_probe = now;
        if is_sweep {
            self.record_sweep_probe(self.candidates.len(), now);
        }
        true
    }

    /// Возвращает true, когда breaker стратегии находится в HalfOpen.
    ///
    /// Вызывается после strategy_ready, поэтому состояние уже пережило
    /// переход по времени.
    fn breaker_is_half_open(&self, strategy: &StrategyId) -> bool {
        self.breakers
            .get(strategy)
            .is_some_and(|breaker| breaker.state() == CircuitBreaker::HalfOpen)
    }

    /// Сбрасывает оценки кандидатов, которые давно не наблюдались.
    ///
    /// Текущая стратегия не сбрасывается: её оценка обновляется каждым
    /// применением. Кандидат без свежих наблюдений снова считается
    /// недоказанным и проверяется обычной пробой, а не promotion по старым
    /// успехам.
    fn expire_stale_scores(&mut self, policy: &SelectionPolicy, now: Duration) {
        let current = self.current.clone();
        let stale = policy.domain_ttl;
        for (strategy, score) in &mut self.scores {
            if current.as_ref() == Some(strategy) {
                continue;
            }
            if score.attempts() > 0 && now.saturating_sub(score.last_updated()) > stale {
                *score = StrategyScore::new();
            }
        }
    }

    /// Возвращает пробу, выданную стратегии последним решением.
    ///
    /// deadline — доменный дедлайн, breaker — токен HalfOpen, если он был
    /// выдан. Selector кладёт оба в pin, чтобы освобождать только свою пробу.
    pub(crate) fn probe_ownership(&self, strategy: &StrategyId) -> Option<ProbeOwnership> {
        let token = *self.probe_deadlines.get(strategy)?;
        Some(ProbeOwnership {
            token,
            breaker: self
                .breakers
                .get(strategy)
                .and_then(Breaker::probe_deadline),
        })
    }

    fn strategy_ready(&mut self, strategy: &StrategyId, now: Duration) -> bool {
        self.expire_probe(strategy, now);
        let Some(breaker) = self.breakers.get_mut(strategy) else {
            return false;
        };
        breaker.refresh(now);
        breaker.ready(now)
    }

    /// Снимает выданную пробу стратегии без приговора.
    ///
    /// Используется, когда поток завершился без явного исхода: отсутствие
    /// ответа не является отказом и не должно позже превратиться в
    /// timeout-провал через expire_probe. Освобождается только проба из
    /// `ownership`: если дедлайн уже переиздан другому потоку, вызов ничего
    /// не меняет.
    pub(crate) fn cancel_probe(&mut self, strategy: &StrategyId, ownership: ProbeOwnership) {
        if self.probe_deadlines.get(strategy) == Some(&ownership.token) {
            self.probe_deadlines.remove(strategy);
        }
        if let Some(deadline) = ownership.breaker {
            if let Some(breaker) = self.breakers.get_mut(strategy) {
                breaker.release_probe(deadline);
            }
        }
    }

    fn expire_probe(&mut self, strategy: &StrategyId, now: Duration) {
        let expired = self
            .probe_deadlines
            .get(strategy)
            .is_some_and(|token| now >= token.deadline);
        if !expired {
            return;
        }
        let Some(token) = self.probe_deadlines.remove(strategy) else {
            return;
        };
        self.settled_probes
            .insert(strategy.clone(), token.generation);
        self.last_probe_outcome = ProbeOutcome::Timeout;
        if let Some(breaker) = self.breakers.get_mut(strategy) {
            breaker.record_failure(now);
        }
    }

    fn permit_strategy(&mut self, strategy: &StrategyId, now: Duration) -> Option<bool> {
        let breaker = self.breakers.get_mut(strategy)?;
        if !breaker.permits(now) {
            return None;
        }
        Some(breaker.state() == CircuitBreaker::HalfOpen)
    }

    fn exploration_candidate(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
    ) -> Option<StrategyId> {
        if !self.dwell_elapsed(policy, now)
            || now.saturating_sub(self.last_probe) < policy.min_dwell
        {
            return None;
        }
        for candidate in candidates {
            if self.current.as_ref() == Some(candidate) || !self.strategy_ready(candidate, now) {
                continue;
            }
            let attempts = self
                .scores
                .get(candidate)
                .map_or(0, StrategyScore::live_attempts);
            if attempts < policy.min_samples {
                return Some(candidate.clone());
            }
        }
        None
    }

    fn best_eligible_candidate(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
        exclude: Option<&StrategyId>,
    ) -> Option<(StrategyId, f64)> {
        let mut best: Option<(StrategyId, f64, f64)> = None;
        for candidate in candidates {
            if exclude == Some(candidate) || !self.strategy_ready(candidate, now) {
                continue;
            }
            let Some(score) = self.scores.get(candidate) else {
                continue;
            };
            if !score.is_eligible(policy.min_samples) {
                continue;
            }
            // Ранжирование между кандидатами использует затухающий score_at(now),
            // а сравнение с hysteresis опирается на базовый score().
            let ranked = score.score_at(now);
            let raw = score.score();
            let replace = best.as_ref().is_none_or(|(best_id, best_ranked, _)| {
                ranked
                    .total_cmp(best_ranked)
                    .then_with(|| best_id.cmp(candidate))
                    == std::cmp::Ordering::Greater
            });
            if replace {
                best = Some((candidate.clone(), ranked, raw));
            }
        }
        best.map(|(id, _, raw)| (id, raw))
    }

    fn best_switch_decision(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
    ) -> Option<Decision> {
        let (best, score) = self.best_eligible_candidate(candidates, policy, now, None)?;
        self.switch_to_candidate(best, score, policy, now, false)
    }

    /// Переключает домен на кандидата.
    ///
    /// recovering=true допустим только когда текущая стратегия заблокирована
    /// breaker'ом: у неё нет пригодного baseline, поэтому достаточно
    /// абсолютного порога hysteresis. Во всех остальных состояниях (Closed,
    /// HalfOpen, проба в полёте) сравнение идёт с оценкой текущей стратегии.
    fn switch_to_candidate(
        &mut self,
        best: StrategyId,
        best_score: f64,
        policy: &SelectionPolicy,
        now: Duration,
        recovering: bool,
    ) -> Option<Decision> {
        let current = self.current.as_ref()?;
        let advantage = if recovering {
            best_score > policy.hysteresis
        } else {
            self.is_sustained_advantage(best_score, policy, now)
        };
        if best == *current
            || !advantage
            || !self.dwell_elapsed(policy, now)
            || !self.budget.allows(now)
        {
            return None;
        }
        if self.scores.get(&best).map_or(0, StrategyScore::successes) == 0 {
            return None;
        }
        // A half-open promotion is a probe reservation. Refuse before the
        // breaker issues its token when the probe budget is exhausted: a
        // promotion must never bypass the budget by riding on Apply.
        if self.breaker_is_half_open(&best) && !self.probe_budget.allows(now) {
            return None;
        }
        let half_open = self.permit_strategy(&best, now)?;
        if !self.budget.record(now) {
            return None;
        }
        if half_open && !self.probe_budget.record(now) {
            return None;
        }
        self.current = Some(best.clone());
        self.switches = self.switches.saturating_add(1);
        self.last_switch = now;
        self.last_switch_reason = Some(if recovering {
            SwitchReason::BreakerRecovery
        } else {
            SwitchReason::SustainedAdvantage
        });
        if half_open {
            self.next_probe_generation = self.next_probe_generation.wrapping_add(1);
            self.probe_deadlines.insert(
                best.clone(),
                ProbeToken {
                    generation: self.next_probe_generation,
                    deadline: now.saturating_add(policy.breaker.probe_timeout),
                },
            );
        }
        Some(if half_open {
            Decision::Probe(best)
        } else {
            Decision::Apply(best)
        })
    }

    /// Возвращает true, когда кандидат лучше текущей стратегии сверх порога.
    fn is_sustained_advantage(
        &self,
        candidate_score: f64,
        policy: &SelectionPolicy,
        now: Duration,
    ) -> bool {
        let current_score = self
            .current
            .as_ref()
            .and_then(|current| self.scores.get(current))
            .filter(|score| score.evidence_wall_ms().is_none())
            .map_or(0.0, StrategyScore::score);

        let _ = now;
        candidate_score > current_score + policy.hysteresis
    }

    /// Возвращает true, когда с последней смены прошёл minimum dwell time.
    fn dwell_elapsed(&self, policy: &SelectionPolicy, now: Duration) -> bool {
        now.saturating_sub(self.last_switch) >= policy.min_dwell
    }
}

#[cfg(test)]
mod tests {
    use super::{DomainState, RuleKey, SelectionPolicy, WouldSwitchReason, PASSIVE_EPISODE_WINDOW};
    use crate::breaker::{BreakerConfig, CircuitBreaker};
    use crate::scoring::AttemptOutcome;
    use adpi_model::{Decision, DomainName, StrategyId};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[test]
    fn sustained_advantage_boundary_is_strict() {
        let current = StrategyId::new("tcp_split");
        let candidate = StrategyId::new("fake_tls");
        let mut state = DomainState::new(
            RuleKey::domain(DomainName::parse("example.com").expect("valid domain")),
            &[current.clone(), candidate.clone()],
            SelectionPolicy::default(),
            Duration::ZERO,
        );
        for _ in 0..20 {
            state
                .scores
                .get_mut(&current)
                .expect("current score")
                .record_success(Duration::from_millis(1), Duration::ZERO);
        }
        for _ in 0..20 {
            state
                .scores
                .get_mut(&candidate)
                .expect("candidate score")
                .record_success(Duration::ZERO, Duration::ZERO);
        }

        let current_score = state.scores[&current].score();
        let candidate_score = state.scores[&candidate].score();
        let exact_advantage = candidate_score - current_score;
        assert!(
            exact_advantage > 0.0 && exact_advantage < 1.0,
            "test needs a real positive advantage, got {exact_advantage}"
        );

        let at_boundary = SelectionPolicy {
            hysteresis: exact_advantage,
            ..SelectionPolicy::default()
        };
        assert!(
            !state.is_sustained_advantage(candidate_score, &at_boundary, state.last_seen),
            "an advantage exactly equal to hysteresis must not switch"
        );

        let below_boundary = SelectionPolicy {
            hysteresis: exact_advantage - 1e-12,
            ..SelectionPolicy::default()
        };
        assert!(
            state.is_sustained_advantage(candidate_score, &below_boundary, state.last_seen),
            "an advantage just above hysteresis must switch"
        );

        let above_boundary = SelectionPolicy {
            hysteresis: exact_advantage + 1e-12,
            ..SelectionPolicy::default()
        };
        assert!(!state.is_sustained_advantage(candidate_score, &above_boundary, state.last_seen));

        // Guard against a silent change of the default threshold.
        assert_eq!(SelectionPolicy::default().hysteresis, 0.05);
    }

    fn shadow_policy() -> SelectionPolicy {
        SelectionPolicy {
            min_dwell: Duration::ZERO,
            ..SelectionPolicy::default()
        }
    }

    fn shadow_ip() -> Ipv4Addr {
        Ipv4Addr::new(198, 51, 100, 77)
    }

    fn shadow_state(candidates: &[StrategyId], policy: SelectionPolicy) -> DomainState {
        DomainState::new(
            RuleKey::domain(DomainName::parse("shadow.example.com").expect("valid domain")),
            candidates,
            policy,
            Duration::ZERO,
        )
    }

    #[test]
    fn a_verdict_banned_current_shadows_a_switch_to_the_next_candidate() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);

        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        let would = state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO,
            )
            .expect("a banned current shadows a switch");

        assert_eq!(would.candidate, b);
        assert_eq!(would.reason, WouldSwitchReason::Verdict);
        assert_eq!(would.evidence, "tls_failing");
        assert_eq!(would.budget_remaining, 6);
        assert_eq!(would.at, Duration::ZERO);
    }

    #[test]
    fn a_banned_candidate_is_skipped_and_reopens_when_its_ban_expires() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);

        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(100),
            Duration::ZERO,
        );
        assert_eq!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    Duration::ZERO
                )
                .expect("a is banned")
                .candidate,
            b
        );

        // Реальная смена уже применилась: current = b, и b тоже забанен.
        state.current = Some(b.clone());
        state.note_verdict_ban(
            shadow_ip(),
            &b,
            "throttled",
            Duration::from_secs(200),
            Duration::ZERO,
        );
        assert_eq!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    Duration::ZERO
                )
                .expect("b is banned")
                .candidate,
            c,
            "a is still banned and must not be returned"
        );

        // Бан a истёк: он снова первый чистый кандидат.
        assert_eq!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    Duration::from_secs(150)
                )
                .expect("b is still banned")
                .candidate,
            a
        );
    }

    #[test]
    fn a_verdict_ban_is_scoped_to_the_observed_address() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);
        let observed = shadow_ip();
        let other = Ipv4Addr::new(198, 51, 100, 78);

        state.note_verdict_ban(
            observed,
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert_eq!(
            state
                .would_switch(&candidates, &policy, Some(observed), false, Duration::ZERO)
                .expect("the ban is visible on the observed address")
                .candidate,
            b
        );
        assert!(
            state
                .would_switch(&candidates, &policy, Some(other), false, Duration::ZERO)
                .is_none(),
            "the same strategy is not banned on another address"
        );
    }
    #[test]
    fn an_ip_verdict_blocks_the_shadow_switch() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);
        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    true,
                    Duration::ZERO
                )
                .is_none(),
            "a dead or intercepted address gets no failover"
        );
    }
    fn passive_policy() -> SelectionPolicy {
        SelectionPolicy {
            passive_failover: true,
            min_dwell: Duration::ZERO,
            breaker: BreakerConfig {
                cooldown: Duration::from_secs(1_200),
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        }
    }

    fn open_breaker(
        state: &mut DomainState,
        strategy: &StrategyId,
        policy: &SelectionPolicy,
        now: Duration,
    ) {
        for _ in 0..policy.breaker.failures {
            state.observe(strategy, AttemptOutcome::Failure, Duration::ZERO, now);
        }
    }

    fn record_successes(state: &mut DomainState, strategy: &StrategyId, attempts: u64) {
        for _ in 0..attempts {
            state.observe(
                strategy,
                AttemptOutcome::Success,
                Duration::ZERO,
                Duration::ZERO,
            );
        }
    }

    #[test]
    fn active_selection_probes_until_the_candidate_has_enough_samples() {
        let candidates = [StrategyId::new("a"), StrategyId::new("b")];
        let [current, candidate] = &candidates;
        let policy = SelectionPolicy {
            min_samples: 3,
            ..shadow_policy()
        };
        for attempts in 2..=4 {
            let mut state = shadow_state(&candidates, policy);
            record_successes(&mut state, candidate, attempts);
            let decision = state.choose_decision(&candidates, &policy, Duration::ZERO);
            if attempts < policy.min_samples {
                assert_eq!(decision, Decision::Probe(candidate.clone()));
                assert_eq!(state.current(), Some(current));
            } else {
                assert_eq!(decision, Decision::Apply(candidate.clone()));
                assert_eq!(state.current(), Some(candidate));
            }
        }
    }

    #[test]
    fn active_selection_compares_the_live_current_even_below_min_samples() {
        let candidates = [StrategyId::new("a"), StrategyId::new("b")];
        let [current, candidate] = &candidates;
        let policy = SelectionPolicy {
            min_samples: 10,
            ..shadow_policy()
        };
        let mut state = shadow_state(&candidates, policy);
        record_successes(&mut state, current, policy.min_samples - 1);
        record_successes(&mut state, candidate, policy.min_samples);
        let score = state.scores[candidate].score();
        assert!(score > policy.hysteresis);
        assert!(score > state.scores[current].score());
        assert!(score < state.scores[current].score() + policy.hysteresis);
        assert_eq!(
            state.choose_decision(&candidates, &policy, Duration::ZERO),
            Decision::Apply(current.clone())
        );
        assert_eq!(state.current(), Some(current));
    }

    #[test]
    fn active_selection_respects_dwell_budget_and_breaker_deadlines() {
        let candidates = [StrategyId::new("a"), StrategyId::new("b")];
        let [current, candidate] = &candidates;
        let deadline = Duration::from_secs(10);
        let tick = Duration::from_nanos(1);
        let policy = SelectionPolicy {
            min_dwell: Duration::from_secs(1),
            max_switches_per_domain_per_hour: 1,
            switch_window: deadline,
            breaker: BreakerConfig {
                cooldown: deadline,
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        };
        for (boundary, spent_budget) in [(policy.min_dwell, false), (deadline, true)] {
            for now in [boundary - tick, boundary, boundary + tick] {
                let mut state = shadow_state(&candidates, policy);
                if spent_budget {
                    assert!(state.budget.record(Duration::ZERO));
                }
                record_successes(&mut state, candidate, policy.min_samples);
                let expected = if now < boundary { current } else { candidate };
                assert_eq!(
                    state.choose_decision(&candidates, &policy, now),
                    Decision::Apply(expected.clone()),
                    "boundary={boundary:?}, now={now:?}"
                );
                assert_eq!(state.current(), Some(expected));
            }
        }

        for now in [deadline - tick, deadline, deadline + tick] {
            let mut state = shadow_state(&candidates, policy);
            open_breaker(&mut state, candidate, &policy, Duration::ZERO);
            let expected = if now < deadline {
                Decision::Apply(current.clone())
            } else {
                Decision::Probe(candidate.clone())
            };
            assert_eq!(state.choose_decision(&candidates, &policy, now), expected);
            assert_eq!(state.current(), Some(current));
        }
    }

    #[test]
    fn a_single_episode_allows_only_one_passive_switch() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);

        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );

        // Второй кандидат тоже падает: в том же эпизоде смены больше нет.
        open_breaker(&mut state, &b, &policy, Duration::from_secs(1));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(2)
            ),
            Decision::Direct,
            "an episode must not cycle through candidates"
        );

        // Окно эпизода истекло, breaker всё ещё Open: смена разрешена.
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                PASSIVE_EPISODE_WINDOW + Duration::from_secs(1)
            ),
            Decision::Apply(c)
        );
    }

    #[test]
    fn a_success_closes_the_passive_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);

        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );
        // Успех текущей стратегии закрывает эпизод, когда breaker принял его
        // (Closed); следующий отказ — новый эпизод.
        state.observe(
            &b,
            AttemptOutcome::Success,
            Duration::ZERO,
            Duration::from_secs(1),
        );
        open_breaker(&mut state, &b, &policy, Duration::from_secs(2));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(3)
            ),
            Decision::Apply(c)
        );
    }
    #[test]
    fn a_success_in_the_breaker_only_path_closes_the_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);

        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );
        // Реальный пассивный путь при auto_switch=false идёт через
        // observe_breaker_only: успех закрывает эпизод.
        state.observe_breaker_only(&b, AttemptOutcome::Success, Duration::from_secs(1));
        open_breaker(&mut state, &b, &policy, Duration::from_secs(2));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(3)
            ),
            Decision::Apply(c),
            "a real success must reopen the episode immediately"
        );
    }

    #[test]
    fn an_ignored_success_does_not_close_the_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);

        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );
        open_breaker(&mut state, &b, &policy, Duration::from_secs(1));
        // Breaker b открыт и успех игнорирует: эпизод не должен закрыться.
        state.observe_breaker_only(&b, AttemptOutcome::Success, Duration::from_secs(2));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(3)
            ),
            Decision::Direct,
            "an ignored success must not allow a second switch"
        );
    }

    #[test]
    fn a_banned_candidate_is_skipped_by_passive_failover() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);
        let ip = Ipv4Addr::new(198, 51, 100, 90);
        state.set_last_ip(Some(ip));
        state.note_verdict_ban(
            ip,
            &b,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );

        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(&candidates, &policy, Some(ip), false, Duration::ZERO),
            Decision::Apply(c),
            "a verdict-banned candidate must not be selected"
        );
    }

    #[test]
    fn the_shadow_does_not_promise_a_switch_inside_a_spent_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);
        state.set_last_ip(Some(shadow_ip()));
        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );
        open_breaker(&mut state, &b, &policy, Duration::from_secs(1));
        assert!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    Duration::from_secs(2)
                )
                .is_none(),
            "the real path cannot switch again in this episode"
        );
    }
    #[test]
    fn an_ip_block_gates_the_real_passive_switch() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);
        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                true,
                Duration::ZERO
            ),
            Decision::Direct,
            "a dead or intercepted address must not spend a switch"
        );
        assert_eq!(state.switches(), 0);
    }

    #[test]
    fn a_recovered_half_open_candidate_is_the_last_resort() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            passive_failover: true,
            min_dwell: Duration::ZERO,
            breaker: BreakerConfig {
                cooldown: Duration::from_secs(1),
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        };
        let mut state = shadow_state(&candidates, policy);
        // b отказал раньше и его cooldown уже истёк; a отказал только что.
        open_breaker(&mut state, &b, &policy, Duration::ZERO);
        open_breaker(&mut state, &a, &policy, Duration::from_millis(1_500));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(2)
            ),
            Decision::Apply(b),
            "a recovered HalfOpen alternative must be usable again"
        );
        let state = &state;
        assert_eq!(
            state
                .breakers
                .get(&StrategyId::new("b"))
                .expect("breaker")
                .state(),
            CircuitBreaker::HalfOpen,
            "promotion must not synthesize a success"
        );
    }

    #[test]
    fn only_a_real_success_closes_a_half_open_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            passive_failover: true,
            min_dwell: Duration::ZERO,
            breaker: BreakerConfig {
                cooldown: Duration::from_secs(1),
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        };
        let mut state = shadow_state(&candidates, policy);
        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        // Cooldown прошёл: текущая стратегия восстанавливается и эпизод пуст.
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(2)
            ),
            Decision::Apply(a.clone())
        );
        // Реальный успех закрывает breaker и эпизод.
        state.observe_breaker_only(&a, AttemptOutcome::Success, Duration::from_millis(2_100));
        open_breaker(&mut state, &a, &policy, Duration::from_secs(3));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_millis(3_200)
            ),
            Decision::Apply(b),
            "a real success starts a new episode and permits one switch"
        );
    }
    #[test]
    fn a_failed_promotion_does_not_switch_again_in_the_episode() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            passive_failover: true,
            min_dwell: Duration::ZERO,
            breaker: BreakerConfig {
                cooldown: Duration::from_secs(1),
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        };
        let mut state = shadow_state(&candidates, policy);
        open_breaker(&mut state, &b, &policy, Duration::ZERO);
        open_breaker(&mut state, &a, &policy, Duration::from_millis(1_500));
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(2)
            ),
            Decision::Apply(b.clone()),
            "the recovered alternative is promoted as the last resort"
        );
        state.observe_breaker_only(&b, AttemptOutcome::Failure, Duration::from_millis(2_100));
        // a уже прошёл cooldown (2.5 s) и был бы повышен, если бы эпизод не
        // запрещал вторую смену.
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(3)
            ),
            Decision::Direct,
            "a failed promotion must not allow a second switch in the episode"
        );
        // Контроль: с тем же состоянием, но без потраченного эпизода, a
        // готов и смена происходит — значит Direct выше дал именно эпизод.
        state.passive_switch_at = None;
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::from_secs(3)
            ),
            Decision::Apply(a),
            "the spent episode, not the breaker, blocks the second switch"
        );
    }

    #[test]
    fn a_spent_episode_hides_a_verdict_driven_shadow_switch() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let c = StrategyId::new("c");
        let candidates = [a.clone(), b.clone(), c.clone()];
        let policy = passive_policy();
        let mut state = shadow_state(&candidates, policy);
        state.set_last_ip(Some(shadow_ip()));
        open_breaker(&mut state, &a, &policy, Duration::ZERO);
        assert_eq!(
            state.stable_decision(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            ),
            Decision::Apply(b.clone())
        );
        // Эпизод потрачен; бан b тоже есть, но реальная смена невозможна.
        state.note_verdict_ban(
            shadow_ip(),
            &b,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::from_secs(1),
        );
        assert!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    Duration::from_secs(2)
                )
                .is_none(),
            "a spent episode blocks the projection even with a verdict ban"
        );
        // Контроль: тот же бан после окна эпизода снова даёт проекцию на
        // здорового c, значит на 2 s вернул None именно эпизод.
        assert_eq!(
            state
                .would_switch(
                    &candidates,
                    &policy,
                    Some(shadow_ip()),
                    false,
                    PASSIVE_EPISODE_WINDOW + Duration::from_secs(1)
                )
                .map(|projection| projection.candidate),
            Some(c),
            "the ban alone would project a switch to c"
        );
    }
    #[test]
    fn shadow_can_be_disabled_by_policy() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            shadow: false,
            ..shadow_policy()
        };
        let mut state = shadow_state(&candidates, policy);

        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert!(state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            )
            .is_none());
    }

    #[test]
    fn an_exhausted_budget_disables_the_shadow_switch() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);
        for _ in 0..policy.max_switches_per_domain_per_hour {
            assert!(state.budget.record(Duration::ZERO));
        }

        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert!(state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            )
            .is_none());
    }

    #[test]
    fn the_shadow_switch_waits_for_the_dwell_time() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy::default();
        let mut state = shadow_state(&candidates, policy);

        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );
        assert!(state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO
            )
            .is_none());
        assert!(state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                policy.min_dwell
            )
            .is_some());
    }

    #[test]
    fn a_breaker_blocked_current_reports_the_breaker_reason() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);
        for _ in 0..policy.breaker.failures {
            state.observe(&a, AttemptOutcome::Failure, Duration::ZERO, Duration::ZERO);
        }
        assert!(state.strategy_blocked(&a, Duration::ZERO));

        let would = state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO,
            )
            .expect("breaker-blocked current shadows a switch");
        assert_eq!(would.reason, WouldSwitchReason::Breaker);
        assert_eq!(would.evidence, "breaker");
    }

    #[test]
    fn the_shadow_switch_changes_neither_current_nor_budget() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = shadow_policy();
        let mut state = shadow_state(&candidates, policy);
        state.note_verdict_ban(
            shadow_ip(),
            &a,
            "tls_failing",
            Duration::from_secs(3_600),
            Duration::ZERO,
        );

        let switches = state.switches();
        let budget_used = state.budget.count(Duration::ZERO);
        let would = state
            .would_switch(
                &candidates,
                &policy,
                Some(shadow_ip()),
                false,
                Duration::ZERO,
            )
            .expect("shadow switch is computed");
        assert_eq!(would.candidate, b);
        assert_eq!(state.current(), Some(&a), "shadow does not change current");
        assert_eq!(state.budget.count(Duration::ZERO), budget_used);
        assert_eq!(state.switches(), switches);
    }

    #[test]
    fn half_open_current_with_exhausted_probe_budget_falls_back_to_closed_candidate() {
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = [a.clone(), b.clone()];
        let policy = SelectionPolicy {
            min_dwell: Duration::ZERO,
            breaker: BreakerConfig {
                cooldown: Duration::from_secs(1),
                ..BreakerConfig::default()
            },
            ..SelectionPolicy::default()
        };
        let mut state = shadow_state(&candidates, policy);

        for _ in 0..policy.min_samples.max(1) {
            state.observe(&b, AttemptOutcome::Success, Duration::ZERO, Duration::ZERO);
        }
        open_breaker(&mut state, &a, &policy, Duration::ZERO);

        let now = Duration::from_secs(2);
        for _ in 0..policy.max_probes_per_domain_per_hour {
            assert!(state.probe_budget.record(now));
        }
        assert_eq!(state.probe_budget_remaining(now), 0);

        assert_eq!(
            state.choose_decision(&candidates, &policy, now),
            Decision::Apply(b.clone()),
            "exhausted probe budget on HalfOpen current must fall back to eligible Closed candidate"
        );
        assert_eq!(state.current(), Some(&b));

        let mut unready = shadow_state(&candidates, policy);
        open_breaker(&mut unready, &a, &policy, Duration::ZERO);
        for _ in 0..policy.max_probes_per_domain_per_hour {
            assert!(unready.probe_budget.record(now));
        }
        assert_eq!(
            unready.choose_decision(&candidates, &policy, now),
            Decision::Direct
        );
    }

    #[test]
    fn t32_observe_breaker_only_activates_success_guard_and_resets_sweep_backoff() {
        let secs = Duration::from_secs;
        let key = RuleKey::Domain(DomainName::parse("passive.example").unwrap());
        let s1 = StrategyId::new("s1");
        let s2 = StrategyId::new("s2");
        let candidates = vec![s1.clone(), s2];
        let mut state =
            DomainState::new(key, &candidates, SelectionPolicy::default(), Duration::ZERO);

        for _ in 0..candidates.len() {
            state.record_sweep_probe(candidates.len(), Duration::ZERO);
        }
        assert!(!state.sweep_allows_probe(Duration::ZERO));

        let _ = state.observe_breaker_only(&s1, AttemptOutcome::Success, secs(5));
        assert!(state.success_guard_active(secs(5)));
        assert!(state.success_guard_active(secs(5) + super::SUCCESS_GUARD - secs(1)));
        assert!(!state.success_guard_active(secs(5) + super::SUCCESS_GUARD));
        assert!(state.sweep_allows_probe(secs(5)));
    }

    #[test]
    fn switch_hold_reason_covers_all_seven_variants_with_fake_clock() {
        use super::SwitchHoldReason;
        use crate::testing::FakeClock;
        use crate::traits::Clock;

        let clock = FakeClock::new();
        let a = StrategyId::new("a");
        let b = StrategyId::new("b");
        let candidates = vec![a.clone(), b.clone()];
        let ip = shadow_ip();

        let base_policy = SelectionPolicy {
            shadow: true,
            min_dwell: Duration::from_secs(30),
            max_switches_per_domain_per_hour: 1,
            ..SelectionPolicy::default()
        };

        // 1. ShadowDisabled
        let no_shadow = SelectionPolicy {
            shadow: false,
            ..base_policy
        };
        let state = shadow_state(&candidates, no_shadow);
        assert_eq!(
            state.switch_hold_reason(&candidates, &no_shadow, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::ShadowDisabled)
        );
        assert_eq!(SwitchHoldReason::ShadowDisabled.label(), "shadow_disabled");

        // 2. IpBlocked
        let state = shadow_state(&candidates, base_policy);
        assert_eq!(
            state.switch_hold_reason(&candidates, &base_policy, Some(ip), true, clock.now()),
            Some(SwitchHoldReason::IpBlocked)
        );
        assert_eq!(SwitchHoldReason::IpBlocked.label(), "ip_blocked");

        // 3. CurrentHealthy
        assert_eq!(
            state.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::CurrentHealthy)
        );
        assert_eq!(SwitchHoldReason::CurrentHealthy.label(), "current_healthy");

        // 4. PassiveEpisodeSpent
        let mut spent = shadow_state(&candidates, base_policy);
        spent.note_verdict_ban(ip, &a, "tls_failing", Duration::from_secs(120), clock.now());
        spent.passive_switch_at = Some(clock.now());
        assert_eq!(
            spent.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::PassiveEpisodeSpent)
        );
        assert_eq!(
            SwitchHoldReason::PassiveEpisodeSpent.label(),
            "passive_episode_spent"
        );

        // 5. AllAlternativesBlocked
        let mut all_blocked = shadow_state(&candidates, base_policy);
        all_blocked.note_verdict_ban(ip, &a, "tls_failing", Duration::from_secs(120), clock.now());
        all_blocked.note_verdict_ban(ip, &b, "tls_failing", Duration::from_secs(120), clock.now());
        assert_eq!(
            all_blocked.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::AllAlternativesBlocked)
        );
        assert_eq!(
            SwitchHoldReason::AllAlternativesBlocked.label(),
            "all_alternatives_blocked"
        );

        // 6. DwellActive { remaining_secs }
        let mut dwell = shadow_state(&candidates, base_policy);
        dwell.note_verdict_ban(ip, &a, "tls_failing", Duration::from_secs(120), clock.now());
        clock.advance(Duration::from_secs(10));
        assert_eq!(
            dwell.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::DwellActive { remaining_secs: 20 })
        );
        assert_eq!(
            SwitchHoldReason::DwellActive { remaining_secs: 20 }.label(),
            "dwell_active"
        );
        assert_eq!(
            SwitchHoldReason::DwellActive { remaining_secs: 20 }.remaining_secs(),
            Some(20)
        );

        // 7. SwitchBudgetExhausted (after dwell expires)
        clock.advance(Duration::from_secs(20));
        assert!(dwell.budget.record(clock.now()));
        assert_eq!(dwell.budget.remaining(clock.now()), 0);
        assert_eq!(
            dwell.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            Some(SwitchHoldReason::SwitchBudgetExhausted)
        );
        assert_eq!(
            SwitchHoldReason::SwitchBudgetExhausted.label(),
            "switch_budget_exhausted"
        );

        // And when budget is available and dwell elapsed, hold reason is None and would_switch is Some.
        let mut ready = shadow_state(&candidates, base_policy);
        ready.note_verdict_ban(ip, &a, "tls_failing", Duration::from_secs(120), clock.now());
        assert_eq!(
            ready.switch_hold_reason(&candidates, &base_policy, Some(ip), false, clock.now()),
            None
        );
        assert!(ready
            .would_switch(&candidates, &base_policy, Some(ip), false, clock.now())
            .is_some());
    }
}
