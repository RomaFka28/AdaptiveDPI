//! Состояние одного домена: текущая стратегия, оценки, breaker и бюджет.
//!
//! Смена стратегии выполняется только при устойчивом преимуществе кандидата:
//! он должен быть доказан минимум по числу наблюдений, превышать текущую
//! стратегию больше чем на порог hysteresis, выдержать minimum dwell time и
//! уложиться в часовой бюджет переключений.
//!
//! Модуль ничего не знает о пакетах и потоках: время и исходы приходят
//! параметрами, поэтому поведение детерминировано.

use std::collections::BTreeMap;
use std::time::Duration;

use adpi_model::{DomainName, StrategyId};

use crate::breaker::{Breaker, CircuitBreaker, SwitchBudget};
use crate::scoring::{AttemptOutcome, StrategyScore};
use crate::selection::SelectionPolicy;

/// Состояние выбора стратегии для одного домена.
///
/// Оценки хранятся для всех кандидатов, включая неактивных: после смены
/// стратегии история не теряется, поэтому стратегия может вернуться, когда
/// снова станет лучше.
#[derive(Clone, Debug, PartialEq)]
pub struct DomainState {
    domain: DomainName,
    current: Option<StrategyId>,
    scores: BTreeMap<StrategyId, StrategyScore>,
    last_switch: Duration,
    budget: SwitchBudget,
    breaker: Breaker,
}

impl DomainState {
    /// Создаёт состояние домена и выбирает первого кандидата как исходного.
    ///
    /// Исходная стратегия не расходует бюджет переключений: это начальное
    /// состояние, а не смена. Пустой список кандидатов оставляет домен в Direct.
    #[must_use]
    pub fn new(
        domain: DomainName,
        candidates: &[StrategyId],
        policy: SelectionPolicy,
        now: Duration,
    ) -> Self {
        let current = candidates.first().cloned();
        let mut scores = BTreeMap::new();
        for candidate in candidates {
            scores.insert(candidate.clone(), StrategyScore::new());
        }

        Self {
            domain,
            current,
            scores,
            last_switch: now,
            budget: SwitchBudget::new(
                policy.max_switches_per_domain_per_hour,
                policy.switch_window,
            ),
            breaker: Breaker::new(policy.breaker),
        }
    }

    /// Возвращает домен, которому принадлежит состояние.
    #[must_use]
    pub const fn domain(&self) -> &DomainName {
        &self.domain
    }

    /// Возвращает текущую стратегию, если она выбрана.
    #[must_use]
    pub fn current(&self) -> Option<&StrategyId> {
        self.current.as_ref()
    }

    /// Возвращает оценку стратегии, если по ней уже были наблюдения.
    #[must_use]
    pub fn score(&self, strategy: &StrategyId) -> Option<&StrategyScore> {
        self.scores.get(strategy)
    }

    /// Возвращает breaker домена.
    #[must_use]
    pub const fn breaker(&self) -> &Breaker {
        &self.breaker
    }

    /// Возвращает бюджет переключений домена.
    #[must_use]
    pub const fn switch_budget(&self) -> &SwitchBudget {
        &self.budget
    }

    /// Возвращает момент последней смены стратегии.
    #[must_use]
    pub const fn last_switch(&self) -> Duration {
        self.last_switch
    }

    /// Возвращает true, когда breaker запрещает работу домена.
    #[must_use]
    pub fn is_blocked(&self, now: Duration) -> bool {
        self.breaker.state().blocks(now)
    }

    /// Проверяет breaker домена и при необходимости переводит его в HalfOpen.
    pub(crate) fn permits(&mut self, now: Duration) -> bool {
        self.breaker.permits(now)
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

        for candidate in candidates {
            self.scores.entry(candidate.clone()).or_default();
        }

        let current_is_valid = self
            .current
            .as_ref()
            .is_some_and(|current| candidates.contains(current));

        if !current_is_valid {
            self.current = candidates.first().cloned();
            self.last_switch = now;
        }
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

        if outcome.is_success() {
            if matches!(self.breaker.state(), CircuitBreaker::Open(_)) {
                return false;
            }
            self.breaker.record_success(now);
            false
        } else {
            self.breaker.record_failure(now)
        }
    }

    /// Выбирает стратегию для нового потока.
    ///
    /// Возвращает текущую стратегию, если преимущество кандидата недостаточно,
    /// dwell time не выдержан, бюджет исчерпан или breaker запрещает работу.
    /// None означает Direct: кандидатов нет либо домен заблокирован.
    pub fn choose(
        &mut self,
        candidates: &[StrategyId],
        policy: &SelectionPolicy,
        now: Duration,
    ) -> Option<StrategyId> {
        if candidates.is_empty() {
            return None;
        }
        if !self.breaker.permits(now) {
            return None;
        }

        let best = candidates
            .iter()
            .filter_map(|candidate| {
                let score = self.scores.get(candidate)?;
                score
                    .is_eligible(policy.min_samples)
                    .then(|| (candidate, score.score()))
            })
            .max_by(|(left_id, left_score), (right_id, right_score)| {
                left_score
                    .total_cmp(right_score)
                    .then_with(|| right_id.cmp(left_id))
            });

        if let Some((best_id, best_score)) = best {
            let switch = self.current.as_ref() != Some(best_id)
                && self.is_sustained_advantage(best_score, policy)
                && self.dwell_elapsed(policy, now)
                && self.budget.record(now);

            if switch {
                self.current = Some(best_id.clone());
                self.last_switch = now;
            }
        }

        self.current.clone()
    }

    /// Возвращает true, когда кандидат лучше текущей стратегии сверх порога.
    fn is_sustained_advantage(&self, candidate_score: f64, policy: &SelectionPolicy) -> bool {
        let current_score = self
            .current
            .as_ref()
            .and_then(|current| self.scores.get(current))
            .map_or(0.0, StrategyScore::score);

        candidate_score > current_score + policy.hysteresis
    }

    /// Возвращает true, когда с последней смены прошёл minimum dwell time.
    fn dwell_elapsed(&self, policy: &SelectionPolicy, now: Duration) -> bool {
        now.saturating_sub(self.last_switch) >= policy.min_dwell
    }
}
