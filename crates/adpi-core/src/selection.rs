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

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, StrategyId};

use crate::traits::Controller;

use crate::breaker::{
    Breaker, BreakerConfig, CircuitBreaker, DEFAULT_MAX_SWITCHES_PER_HOUR, DEFAULT_SWITCH_WINDOW,
};
use crate::domain_state::DomainState;
use crate::scoring::{AttemptOutcome, MIN_SCORE_SAMPLES};

/// Порог устойчивого преимущества по умолчанию.
///
/// Кандидат должен превышать текущую стратегию больше чем на эту величину.
/// Значение — стартовая гипотеза до измерений на реальном трафике.
pub const DEFAULT_HYSTERESIS: f64 = 0.05;

/// Minimum dwell time по умолчанию: стратегия живёт не меньше минуты.
pub const DEFAULT_MIN_DWELL: Duration = Duration::from_secs(60);

/// Число суммарных отказов, открывающих глобальный breaker.
pub const DEFAULT_GLOBAL_BREAKER_FAILURES: u32 = 12;

/// Ёмкость карты привязок потоков по умолчанию.
pub const DEFAULT_PIN_CAPACITY: usize = 4_096;

/// TTL привязки потока по умолчанию.
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(120);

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
    /// Окно бюджета переключений.
    pub switch_window: Duration,
    /// Пороги breaker отдельной стратегии.
    pub breaker: BreakerConfig,
    /// Пороги глобального breaker.
    pub global_breaker: BreakerConfig,
    /// Максимум одновременно привязанных потоков.
    pub pin_capacity: usize,
    /// TTL привязки потока без новых решений.
    pub pin_ttl: Duration,
}

impl Default for SelectionPolicy {
    fn default() -> Self {
        Self {
            hysteresis: DEFAULT_HYSTERESIS,
            min_dwell: DEFAULT_MIN_DWELL,
            min_samples: MIN_SCORE_SAMPLES,
            max_switches_per_domain_per_hour: DEFAULT_MAX_SWITCHES_PER_HOUR,
            switch_window: DEFAULT_SWITCH_WINDOW,
            breaker: BreakerConfig::default(),
            global_breaker: BreakerConfig {
                failures: DEFAULT_GLOBAL_BREAKER_FAILURES,
                ..BreakerConfig::default()
            },
            pin_capacity: DEFAULT_PIN_CAPACITY,
            pin_ttl: DEFAULT_PIN_TTL,
        }
    }
}

#[derive(Clone, Debug)]
struct FlowPin {
    strategy: StrategyId,
    probe: bool,
    last_seen: Duration,
}

/// Селектор стратегий для набора доменов.
///
/// Глобальный breaker считает все отказы в скользящем окне. При диффузной
/// деградации все домены, включая здоровые, получают Direct.
#[derive(Debug)]
pub struct Selector {
    policy: SelectionPolicy,
    global: Breaker,
    domains: BTreeMap<DomainName, DomainState>,
    pins: HashMap<FlowKey, FlowPin>,
}

impl Selector {
    /// Создаёт селектор с заданной политикой.
    #[must_use]
    pub fn new(policy: SelectionPolicy) -> Self {
        let global = Breaker::new(policy.global_breaker);
        Self {
            policy,
            global,
            domains: BTreeMap::new(),
            pins: HashMap::new(),
        }
    }

    /// Возвращает действующую политику.
    #[must_use]
    pub const fn policy(&self) -> &SelectionPolicy {
        &self.policy
    }

    /// Возвращает глобальный breaker.
    #[must_use]
    pub const fn global_breaker(&self) -> &Breaker {
        &self.global
    }

    /// Возвращает состояние домена, если домен уже встречался.
    #[must_use]
    pub fn domain_state(&self, domain: &DomainName) -> Option<&DomainState> {
        self.domains.get(domain)
    }

    /// Возвращает привязанную стратегию потока, пока handshake не завершён.
    #[must_use]
    pub fn pinned_strategy(&self, flow: &FlowKey) -> Option<&StrategyId> {
        self.pins.get(flow).map(|pin| &pin.strategy)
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
        let policy = self.policy;
        let state = self
            .domains
            .entry(domain.clone())
            .or_insert_with(|| DomainState::new(domain.clone(), &[], policy, now));
        state.ensure_candidates(candidates, now);
        state
    }

    /// Принимает решение по пакету потока.
    ///
    /// Поток привязывается к выбранной стратегии до complete_handshake. Если
    /// глобальный или доменный breaker открыт, возвращается Direct и поток не
    /// привязывается. Отсутствие кандидатов также даёт Direct.
    ///
    /// Уже привязанный поток не участвует в half-open: повторный или
    /// ретранслированный пакет продолжает ту же стратегию, не расходуя новую
    /// пробу. HalfOpen сам по себе не переводит такой поток в Direct; это
    /// делают только открытый breaker или исчезновение стратегии из кандидатов.
    pub fn decide(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        candidates: &[StrategyId],
        now: Duration,
    ) -> Decision {
        if let Some(pin) = self.pins.get_mut(flow) {
            if !candidates.contains(&pin.strategy) {
                // Стратегия исчезла из конфигурации: привязка недействительна.
                self.pins.remove(flow);
            } else {
                pin.last_seen = now;
                let domain_blocked = self
                    .domains
                    .get(domain)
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
            self.ensure_domain(domain, candidates, now);
            return Decision::Direct;
        }

        let policy = self.policy;
        let decision = {
            let state = self.ensure_domain(domain, candidates, now);
            state.choose_decision(candidates, &policy, now)
        };

        let is_probe = matches!(decision, Decision::Probe(_));
        match decision {
            Decision::Direct => Decision::Direct,
            Decision::Apply(strategy) | Decision::Probe(strategy) => {
                if !self.global.permits(now) {
                    return Decision::Direct;
                }
                self.pins.insert(
                    *flow,
                    FlowPin {
                        strategy: strategy.clone(),
                        probe: is_probe || self.global.state() == CircuitBreaker::HalfOpen,
                        last_seen: now,
                    },
                );
                if is_probe || self.global.state() == CircuitBreaker::HalfOpen {
                    Decision::Probe(strategy)
                } else {
                    Decision::Apply(strategy)
                }
            }
            Decision::Quarantine(_) => Decision::Direct,
        }
    }

    /// Удаляет истёкшие привязки при достижении ёмкости.
    fn prune_pins(&mut self, now: Duration) {
        if self.pins.len() < self.policy.pin_capacity {
            return;
        }
        let ttl = self.policy.pin_ttl;
        self.pins
            .retain(|_, pin| now.saturating_sub(pin.last_seen) < ttl);
    }

    /// Снимает все pin-привязки после смены конфигурации.
    pub fn clear_pins(&mut self) {
        self.pins.clear();
    }

    /// Снимает привязку потока после завершения handshake.
    ///
    /// Возвращает true, если привязка существовала.
    pub fn complete_handshake(&mut self, flow: &FlowKey) -> bool {
        self.pins.remove(flow).is_some()
    }

    /// Учитывает успешное завершение handshake.
    ///
    /// Успех может закрыть глобальный breaker, только если тот находится в
    /// HalfOpen: пока breaker открыт, запоздавшие успехи игнорируются.
    pub fn record_success(
        &mut self,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.ensure_domain(domain, &[], now).observe(
            strategy,
            AttemptOutcome::Success,
            latency,
            now,
        );

        self.global.record_success(now);
    }

    /// Учитывает неуспешное завершение handshake.
    ///
    /// Если breaker домена открылся этим отказом, событие считается глобальным
    /// отказом. Отказ во время half-open пробы глобального breaker снова
    /// открывает его.
    pub fn record_failure(
        &mut self,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.record_failure_internal(domain, strategy, latency, now, true);
    }

    /// Учитывает отказ конкретного потока, не считая пробу глобальной деградацией.
    pub fn record_failure_for_flow(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        let is_probe = self
            .pins
            .get(flow)
            .is_some_and(|pin| pin.probe && pin.strategy == *strategy);
        self.record_failure_internal(domain, strategy, latency, now, !is_probe);
    }

    fn record_failure_internal(
        &mut self,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
        count_global: bool,
    ) {
        let _ = self.ensure_domain(domain, &[], now).observe(
            strategy,
            AttemptOutcome::Failure,
            latency,
            now,
        );

        if count_global {
            self.global.record_failure(now);
        }
    }
}

/// Adapter, который подключает Selector к Controller pipeline.
#[derive(Debug)]
pub struct SelectorController {
    selector: Mutex<Selector>,
    candidates: Mutex<BTreeMap<DomainName, Vec<StrategyId>>>,
    last_now: Mutex<Option<Duration>>,
}

impl SelectorController {
    /// Создаёт adapter с точным сопоставлением домен и кандидатов.
    #[must_use]
    pub fn new(policy: SelectionPolicy, candidates: BTreeMap<DomainName, Vec<StrategyId>>) -> Self {
        Self {
            selector: Mutex::new(Selector::new(policy)),
            candidates: Mutex::new(candidates),
            last_now: Mutex::new(None),
        }
    }

    /// Заменяет карту кандидатов после config apply и снимает старые pins.
    pub fn set_candidates(&mut self, candidates: BTreeMap<DomainName, Vec<StrategyId>>) {
        *self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = candidates;
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_pins();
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
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .domain_state(domain)
            .cloned()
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
        let candidates = self
            .candidates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let empty = Vec::new();
        let candidates = candidates.get(domain).unwrap_or(&empty);
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .decide(flow, domain, candidates, now)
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
        *self
            .last_now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now);
        self.decide_with_now(flow, domain, now)
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn complete_flow(&mut self, flow: &FlowKey) {
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .complete_handshake(flow);
    }

    fn record_success(
        &mut self,
        _flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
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
        self.selector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_failure_for_flow(flow, domain, strategy, latency, now);
    }
}
