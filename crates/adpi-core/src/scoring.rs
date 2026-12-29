//! Оценка стратегий: EWMA задержки и успешности, Wilson lower bound.
//!
//! Оценка консервативна намеренно. Wilson lower bound наказывает малое число
//! наблюдений, поэтому один удачный запуск не делает новую стратегию лидером.
//! EWMA сглаживает шум задержки, а штраф за задержку ограничен сверху, чтобы
//! медленная, но успешная стратегия не обнуляла счёт полностью.
//!
//! Итоговый счёт умножает Wilson bound на EWMA успешности. Это recency-фактор:
//! сырые счётчики живут всё время жизни домена, и без него сотня старых успехов
//! перевешивала бы свежие отказы (например, 100 успехов, затем 3 отказа:
//! Wilson bound остаётся около 0.93, а EWMA успешности падает до 0.51).
//!
//! Модуль чистый: время приходит параметром, ни системных часов, ни sleep,
//! ни случайности внутри нет.

use std::time::Duration;

/// Квантиль нормального распределения для 95% доверительного интервала.
pub const WILSON_Z: f64 = 1.96;

/// Минимум наблюдений, после которого стратегия участвует в выборе.
///
/// Ниже порога Wilson lower bound слишком широк, и стратегия считается
/// недоказанной независимо от того, сколько у неё было успехов.
pub const MIN_SCORE_SAMPLES: u64 = 5;

/// Бюджет задержки handshake, соответствующий целевым p95 ≤ 20 ms.
pub const LATENCY_BUDGET: Duration = Duration::from_millis(20);

/// Максимальный штраф за задержку: половина единицы успешности.
pub const LATENCY_PENALTY_WEIGHT: f64 = 0.5;

/// Период полураспада (half-life) экспоненциального затухания оценки.
pub const DECAY_HALF_LIFE: Duration = Duration::from_secs(600);

/// Коэффициент экспоненциального затухания за прошедшее время.
///
/// При `elapsed == 0` возвращает `1.0`, при `elapsed == DECAY_HALF_LIFE` — `0.5`.
#[must_use]
pub fn decay_factor(elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        return 1.0;
    }
    let half_life_secs = DECAY_HALF_LIFE.as_secs_f64();
    0.5_f64.powf(elapsed.as_secs_f64() / half_life_secs)
}

/// Коэффициент EWMA успешности. Первое наблюдение задаёт значение напрямую.
///
/// α=0.2 — граница recency: два свежих отказа после длинной успешной истории
/// ещё не демотируют стратегию, а третий уже перевешивает (см.
/// tests/selection.rs::recency_boundary_two_failures_stay_three_switch).
const SUCCESS_EWMA_ALPHA: f64 = 0.2;

/// Коэффициент EWMA задержки. Задержка меняется медленнее успешности.
const LATENCY_EWMA_ALPHA: f64 = 0.2;

/// Исход одной попытки применить стратегию.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Handshake завершился без ошибки.
    Success,
    /// Handshake не завершился: RST, timeout или ошибка преобразования.
    Failure,
}

impl AttemptOutcome {
    /// Возвращает true для успешной попытки.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// Накопленная оценка одной стратегии для одного домена.
///
/// Хранит сырые счётчики для Wilson lower bound, EWMA успешности и задержки,
/// серию последовательных отказов и время последнего наблюдения. Значения
/// сравниваются через StrategyScore::score, а не напрямую.
#[derive(Clone, Debug, PartialEq)]
pub struct StrategyScore {
    attempts: u64,
    successes: u64,
    ewma_success: f64,
    ewma_latency_micros: f64,
    consecutive_failures: u32,
    /// Время последней служебной правки оценки (сортировка/статус).
    last_updated: Duration,
    /// Время последнего наблюдённого свидетельства.
    ///
    /// Отдельно от last_updated: применённый приор перебазирует
    /// last_updated на момент применения, чтобы не истечь по TTL домена, но
    /// само свидетельство остаётся старым. Персистентный ранг обязан
    /// сохранять именно возраст свидетельства, иначе старый ранг переживал бы
    /// 24-часовой TTL через перезапуски.
    evidence_at: Duration,
    /// Настенное время свидетельства, если оценка заполнена сохранённым
    /// рангом. Живые наблюдения сбрасывают его в None: их возраст считается
    /// по монотонным часам. Нужно, чтобы повторное сохранение после
    /// перезагрузки не выдавало 23-часовой приор за свежий.
    evidence_wall_ms: Option<u64>,
}

impl StrategyScore {
    /// Создаёт пустую оценку без наблюдений.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            attempts: 0,
            successes: 0,
            ewma_success: 0.0,
            ewma_latency_micros: 0.0,
            consecutive_failures: 0,
            last_updated: Duration::ZERO,
            evidence_at: Duration::ZERO,
            evidence_wall_ms: None,
        }
    }

    /// Учитывает одну попытку и её задержку.
    pub fn record(&mut self, outcome: AttemptOutcome, latency: Duration, now: Duration) {
        // После перезапуска совместимость сети неизвестна. Первое локальное
        // наблюдение начинает свою выборку, не освежая сохранённые счётчики.
        if self.evidence_wall_ms.is_some() {
            *self = Self::new();
        }
        self.attempts = self.attempts.saturating_add(1);

        if outcome.is_success() {
            self.successes = self.successes.saturating_add(1);
            self.consecutive_failures = 0;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        }

        let success_sample = if outcome.is_success() { 1.0 } else { 0.0 };
        self.ewma_success = if self.attempts == 1 {
            success_sample
        } else {
            SUCCESS_EWMA_ALPHA * success_sample + (1.0 - SUCCESS_EWMA_ALPHA) * self.ewma_success
        };

        let latency_sample = latency.as_secs_f64() * 1_000_000.0;
        self.ewma_latency_micros = if self.attempts == 1 {
            latency_sample
        } else {
            LATENCY_EWMA_ALPHA * latency_sample
                + (1.0 - LATENCY_EWMA_ALPHA) * self.ewma_latency_micros
        };

        // Поздний исход не должен откатывать время оценки назад.
        self.last_updated = self.last_updated.max(now);
        self.evidence_at = self.evidence_at.max(now);
        self.evidence_wall_ms = None;
    }

    /// Учитывает успешную попытку.
    pub fn record_success(&mut self, latency: Duration, now: Duration) {
        self.record(AttemptOutcome::Success, latency, now);
    }

    /// Учитывает неуспешную попытку.
    pub fn record_failure(&mut self, latency: Duration, now: Duration) {
        self.record(AttemptOutcome::Failure, latency, now);
    }

    /// Возвращает число учтённых попыток.
    #[must_use]
    pub const fn attempts(&self) -> u64 {
        self.attempts
    }

    /// Возвращает число успешных попыток.
    #[must_use]
    pub const fn successes(&self) -> u64 {
        self.successes
    }

    /// Возвращает длину текущей серии отказов.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Возвращает сглаженную успешность в диапазоне 0..=1.
    #[must_use]
    pub const fn ewma_success(&self) -> f64 {
        self.ewma_success
    }

    /// Возвращает сглаженную задержку handshake.
    #[must_use]
    pub fn ewma_latency(&self) -> Duration {
        let micros = self.ewma_latency_micros.round();
        Duration::from_micros(if micros >= 0.0 { micros as u64 } else { 0 })
    }

    /// Возвращает время последнего наблюдения.
    ///
    /// Поле диагностическое: сейчас его никто не читает для выбора стратегии.
    /// Оно нужно будущему status/doctor, чтобы показать свежесть оценки, и
    /// намеренно не влияет на score — иначе сравнение зависело бы от момента
    /// вызова. Recency уже учтена в StrategyScore::score через EWMA.
    #[must_use]
    pub const fn last_updated(&self) -> Duration {
        self.last_updated
    }

    /// Возвращает нижнюю границу Wilson для доли успехов.
    ///
    /// При нуле попыток граница равна нулю: без наблюдений доказательств нет.
    #[must_use]
    pub fn wilson_lower_bound(&self) -> f64 {
        if self.attempts == 0 {
            return 0.0;
        }

        let n = self.attempts as f64;
        let successes = self.successes as f64;
        let p = successes / n;
        let z_squared = WILSON_Z * WILSON_Z;
        let denominator = 1.0 + z_squared / n;
        let centre = p + z_squared / (2.0 * n);
        let margin = WILSON_Z * (p * (1.0 - p) / n + z_squared / (4.0 * n * n)).sqrt();

        ((centre - margin) / denominator).clamp(0.0, 1.0)
    }

    /// Возвращает штраф за сглаженную задержку в диапазоне 0..=0.5.
    ///
    /// Задержка ниже бюджета штрафуется пропорционально, выше бюджета — на
    /// максимальную величину. Пустая оценка штрафа не имеет.
    #[must_use]
    pub fn latency_penalty(&self) -> f64 {
        if self.attempts == 0 {
            return 0.0;
        }

        let ratio =
            (self.ewma_latency().as_secs_f64() / LATENCY_BUDGET.as_secs_f64()).clamp(0.0, 1.0);
        ratio * LATENCY_PENALTY_WEIGHT
    }

    /// Возвращает итоговый счёт: Wilson bound, взвешенный свежей успешностью,
    /// минус штраф за задержку.
    ///
    /// Множитель EWMA успешности не даёт накопленной за всё время жизни домена
    /// статистике победить свежие отказы. Счёт по-прежнему в диапазоне 0..=1 и
    /// консервативен для малого числа наблюдений.
    #[must_use]
    pub fn score(&self) -> f64 {
        (self.wilson_lower_bound() * self.ewma_success - self.latency_penalty()).max(0.0)
    }

    /// Возвращает итоговый счёт с экспоненциальным затуханием к моменту `now`.
    ///
    /// При `now <= evidence_at` коэффициент затухания равен `1.0`, поэтому
    /// значение совпадает с [`Self::score`]. Сама нижняя граница Wilson не
    /// искажается затуханием.
    #[must_use]
    pub fn score_at(&self, now: Duration) -> f64 {
        let elapsed = now.saturating_sub(self.evidence_at);
        let decayed = self.wilson_lower_bound() * self.ewma_success * decay_factor(elapsed);
        (decayed - self.latency_penalty()).max(0.0)
    }

    /// Число попыток в этой сети без сохранённого ранга предыдущего запуска.
    pub(crate) const fn live_attempts(&self) -> u64 {
        if self.evidence_wall_ms.is_some() {
            0
        } else {
            self.attempts
        }
    }

    /// Возвращает true, когда наблюдений достаточно для участия в выборе.
    #[must_use]
    pub const fn is_eligible(&self, min_samples: u64) -> bool {
        self.evidence_wall_ms.is_none() && self.attempts >= min_samples
    }

    /// Заполняет оценку сохранёнными счётчиками ранга.
    ///
    /// Это не наблюдение: задержка неизвестна, поэтому штраф не начисляется,
    /// а EWMA успешности восстанавливается из доли успехов. Серия отказов
    /// сбрасывается. `last_updated` сдвигается на now, чтобы применённый ранг
    /// не истёк по TTL домена в момент применения.
    pub fn seed(
        &mut self,
        attempts: u64,
        successes: u64,
        now: Duration,
        evidence_at: Duration,
        evidence_wall_ms: Option<u64>,
    ) {
        if attempts == 0 {
            return;
        }
        self.attempts = attempts;
        self.successes = successes.min(attempts);
        self.ewma_success = self.successes as f64 / attempts as f64;
        self.ewma_latency_micros = 0.0;
        self.consecutive_failures = 0;
        self.last_updated = now;
        self.evidence_at = evidence_at.min(now);
        self.evidence_wall_ms = evidence_wall_ms;
    }

    /// Возвращает время последнего наблюдённого свидетельства.
    #[must_use]
    pub const fn evidence_at(&self) -> Duration {
        self.evidence_at
    }

    /// Возвращает настенное время свидетельства применённого приора.
    #[must_use]
    pub const fn evidence_wall_ms(&self) -> Option<u64> {
        self.evidence_wall_ms
    }
}

impl Default for StrategyScore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::StrategyScore;
    use std::time::Duration;

    #[test]
    fn active_selection_requires_min_samples_from_live_observations() {
        let mut score = StrategyScore::new();
        for attempts in 1..=3 {
            score.record_success(Duration::ZERO, Duration::ZERO);
            assert_eq!(score.is_eligible(2), attempts >= 2);
        }

        score.seed(3, 3, Duration::ZERO, Duration::ZERO, Some(1));
        assert!(!score.is_eligible(2));
    }

    #[test]
    fn exponential_decay_uses_ten_minute_half_life_without_mutating_wilson() {
        let mut score = StrategyScore::new();
        for _ in 0..10 {
            score.record_success(Duration::ZERO, Duration::ZERO);
        }
        let base = score.score();
        let wilson = score.wilson_lower_bound();

        assert!((score.score_at(Duration::ZERO) - base).abs() < 1e-12);
        let at_half_life = score.score_at(super::DECAY_HALF_LIFE);
        assert!(
            (at_half_life - base * 0.5).abs() < 1e-9,
            "expected half score {expected}, got {at_half_life}",
            expected = base * 0.5
        );
        let at_two_half_lives = score.score_at(super::DECAY_HALF_LIFE * 2);
        assert!((at_two_half_lives - base * 0.25).abs() < 1e-9);
        assert!((score.wilson_lower_bound() - wilson).abs() < 1e-12);

        // Момент раньше последнего свидетельства не усиливает оценку.
        let mut later = StrategyScore::new();
        later.record_success(Duration::ZERO, Duration::from_secs(120));
        assert!((later.score_at(Duration::from_secs(60)) - later.score()).abs() < 1e-12);
    }
}
