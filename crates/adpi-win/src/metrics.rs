//! Локальные метрики процесса: счётчики и задержки только в памяти.
//!
//! Блок намеренно не содержит сети, сокетов и фоновых отправителей: снимок
//! доступен только текущему процессу и CLI через IPC. Исходящая телеметрия не
//! реализуется и не может быть включена флагом (см. [`TELEMETRY_ENABLED`]).
//!
//! Имена метрик — канонические константы `adpi_core::metric_names`, чтобы
//! pipeline, селектор и адаптер писали в одни и те же счётчики без дублирования
//! литералов. Публичные алиасы ниже сохраняют прежние имена для вызывающих.
//! Незнакомые счётчики сохраняются в карте снимка, но не попадают в
//! типизированные поля; незнакомые наблюдения задержки игнорируются.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use adpi_core::Metrics;
use serde::{Deserialize, Serialize};

/// Счётчик переходов в passthrough из-за внутренней ошибки (только доставленные).
pub use adpi_core::metric_names::ADAPTER_FAIL_OPEN_METRIC as FAIL_OPEN_METRIC;
/// Счётчик реально потерянных пакетов адаптера (не overflow-direct).
pub use adpi_core::metric_names::ADAPTER_QUEUE_DROP_METRIC as QUEUE_DROP_METRIC;
/// Счётчик неуспешных handshake.
pub use adpi_core::metric_names::HANDSHAKE_FAILURE_METRIC as FAILURE_METRIC;
/// Счётчик пакетов, потерянных при закрытии handle или после него.
pub const LOST_PACKET_METRIC: &str = "adapter.lost_packets";
/// Счётчик закрытий, сдавшихся по таймауту fail-open бюджета.
pub const CLOSE_TIMEOUT_METRIC: &str = "adapter.close_timeouts";
/// Счётчик неудачных `WinDivertShutdown`.
pub const SHUTDOWN_FAILURE_METRIC: &str = "adapter.shutdown_failures";
/// Наблюдение задержки handshake.
pub use adpi_core::metric_names::HANDSHAKE_LATENCY_METRIC as LATENCY_METRIC;
/// Счётчик успешно завершённых handshake.
pub use adpi_core::metric_names::HANDSHAKE_SUCCESS_METRIC as SUCCESS_METRIC;
/// Счётчик настоящих смен стратегии.
pub use adpi_core::metric_names::STRATEGY_SWITCH_METRIC;

/// Сколько последних наблюдений задержки хранится для перцентилей.
pub const MAX_LATENCY_SAMPLES: usize = 512;
/// Исходящая телеметрия отключена на уровне контракта.
pub const TELEMETRY_ENABLED: bool = false;

/// Сводка по задержке handshake.
///
/// Перцентили считаются по последним [`MAX_LATENCY_SAMPLES`] наблюдениям
/// методом ближайшего ранга, поэтому результат детерминирован.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySnapshot {
    /// Сколько наблюдений получено всего.
    pub samples: u64,
    /// Сколько наблюдений попало в текущее окно.
    pub window: u64,
    /// Медиана задержки, микросекунды.
    pub p50_micros: u64,
    /// 95-й перцентиль задержки, микросекунды.
    pub p95_micros: u64,
    /// Максимальная задержка в окне, микросекунды.
    pub max_micros: u64,
}

impl LatencySnapshot {
    /// Медиана в микросекундах под именем evidence-поля p50_us.
    #[must_use]
    pub const fn p50_us(&self) -> u64 {
        self.p50_micros
    }

    /// 95-й перцентиль в микросекундах под именем evidence-поля p95_us.
    #[must_use]
    pub const fn p95_us(&self) -> u64 {
        self.p95_micros
    }
}

/// Плоская проекция снимка для live-evidence и отчётов.
///
/// Поля совпадают с именами, которые требует согласованное окно Task 7:
/// p50_us, p95_us, queue_drops, fail_open, close_timeouts. Значения берутся
/// из того же bounded-окна и счётчиков, что видит status, поэтому evidence не
/// может показать другой percentile или счётчик. Это только чтение: структура
/// не создаёт фоновых отправителей и не включает телеметрию.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsEvidence {
    /// Медиана handshake latency в микросекундах.
    pub p50_us: u64,
    /// 95-й перцентиль handshake latency в микросекундах.
    pub p95_us: u64,
    /// Настоящие потери очереди адаптера.
    ///
    /// Сюда попадает только пакет, который уже изъят у драйвера и не может
    /// быть доставлен: неудачная direct-отправка вытесненного, impostor- или
    /// loopback-пакета, возврат после close, неудачная переинжекция при close
    /// и очередь, потерянная по close-timeout. Успешная overflow-direct
    /// доставка потерей не считается.
    pub queue_drops: u64,
    /// Доставленные fail-open оригиналы.
    pub fail_open: u64,
    /// Закрытия, сдавшиеся по fail-open бюджету.
    pub close_timeouts: u64,
}

/// Неизменяемый снимок локальных метрик.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Успешные handshake.
    pub success: u64,
    /// Неуспешные handshake.
    pub failure: u64,
    /// Переходы в passthrough из-за ошибки.
    pub fail_open: u64,
    /// Реально потерянные пакеты адаптера.
    ///
    /// Контракт Task 7: это не «вытесненные из очереди», а пакеты, которые
    /// уже изъяты у драйвера и не могут быть доставлены — неудачная
    /// direct-отправка вытесненного, impostor- или loopback-пакета, возврат
    /// после close, неудачная переинжекция при close и очередь, потерянная по
    /// close-timeout. Успешная overflow-direct доставка потерей не считается.
    pub queue_drops: u64,
    /// Смены стратегии.
    pub strategy_switches: u64,
    /// Сводка задержки.
    pub latency: LatencySnapshot,
    /// Все счётчики, включая незнакомые полярному снимку имена.
    pub counters: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
struct MetricsState {
    counters: BTreeMap<String, u64>,
    samples: u64,
    window: VecDeque<Duration>,
}

/// Локальный sink метрик, реализующий порт [`Metrics`].
///
/// Все методы потокобезопасны; состояние защищено мьютексом, а снимок строится
/// без блокировки сети и без обращения к файлам.
///
/// Клоны разделяют одно состояние: сервис может сохранить handle и позже
/// отдать его pipeline, а `status` увидит те же счётчики. Пока production
/// композиция Pipeline/Selector/WinDivert не собрана, сервис показывает
/// честные нули, а не данные драйвера.
#[derive(Clone, Debug, Default)]
pub struct LocalMetrics {
    state: Arc<Mutex<MetricsState>>,
}

impl LocalMetrics {
    /// Создаёт пустой sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Возвращает согласованный снимок счётчиков и задержек.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let state = self.lock();
        let mut sorted: Vec<Duration> = state.window.iter().copied().collect();
        sorted.sort_unstable();
        let max = sorted.last().copied().unwrap_or_default();

        MetricsSnapshot {
            success: counter(&state.counters, SUCCESS_METRIC),
            failure: counter(&state.counters, FAILURE_METRIC),
            fail_open: counter(&state.counters, FAIL_OPEN_METRIC),
            queue_drops: counter(&state.counters, QUEUE_DROP_METRIC),
            strategy_switches: counter(&state.counters, STRATEGY_SWITCH_METRIC),
            latency: LatencySnapshot {
                samples: state.samples,
                window: u64::try_from(sorted.len()).unwrap_or(u64::MAX),
                p50_micros: micros(percentile(&sorted, 50)),
                p95_micros: micros(percentile(&sorted, 95)),
                max_micros: micros(max),
            },
            counters: state.counters.clone(),
        }
    }

    /// Возвращает плоскую evidence-проекцию текущего снимка.
    ///
    /// Один снимок читается под одним lock, поэтому p50/p95 и счётчики
    /// относятся к одному и тому же моменту. Поля p50_us/p95_us — те же
    /// значения, что p50_micros/p95_micros в status.
    #[must_use]
    pub fn evidence(&self) -> MetricsEvidence {
        let snapshot = self.snapshot();
        MetricsEvidence {
            p50_us: snapshot.latency.p50_us(),
            p95_us: snapshot.latency.p95_us(),
            queue_drops: snapshot.queue_drops,
            fail_open: snapshot.fail_open,
            close_timeouts: counter(&snapshot.counters, CLOSE_TIMEOUT_METRIC),
        }
    }

    /// Сбрасывает счётчики и окно задержки.
    pub fn reset(&self) {
        *self.lock() = MetricsState::default();
    }

    fn lock(&self) -> MutexGuard<'_, MetricsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Metrics for LocalMetrics {
    fn increment(&self, metric: &str, delta: u64) {
        let mut state = self.lock();
        let entry = state.counters.entry(metric.to_owned()).or_default();
        *entry = entry.saturating_add(delta);
    }

    fn observe(&self, metric: &str, value: Duration) {
        if metric != LATENCY_METRIC {
            return;
        }
        let mut state = self.lock();
        state.samples = state.samples.saturating_add(1);
        if state.window.len() == MAX_LATENCY_SAMPLES {
            state.window.pop_front();
        }
        state.window.push_back(value);
    }
}

fn counter(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let rank = (percent * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

fn micros(value: Duration) -> u64 {
    u64::try_from(value.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognized_counters_fill_snapshot_fields() {
        let metrics = LocalMetrics::new();
        metrics.increment(SUCCESS_METRIC, 7);
        metrics.increment(FAILURE_METRIC, 2);
        metrics.increment(FAIL_OPEN_METRIC, 1);
        metrics.increment(QUEUE_DROP_METRIC, 3);
        metrics.increment(STRATEGY_SWITCH_METRIC, 4);
        metrics.increment("pipeline.packets", 11);

        let snapshot = metrics.snapshot();

        assert_eq!(snapshot.success, 7);
        assert_eq!(snapshot.failure, 2);
        assert_eq!(snapshot.fail_open, 1);
        assert_eq!(snapshot.queue_drops, 3);
        assert_eq!(snapshot.strategy_switches, 4);
        assert_eq!(snapshot.counters.get("pipeline.packets"), Some(&11));
    }

    #[test]
    fn latency_percentiles_use_nearest_rank() {
        let metrics = LocalMetrics::new();
        for value in [10, 20, 30, 40] {
            metrics.observe(LATENCY_METRIC, Duration::from_micros(value));
        }
        metrics.observe("other.metric", Duration::from_micros(999));

        let latency = metrics.snapshot().latency;

        assert_eq!(latency.samples, 4);
        assert_eq!(latency.window, 4);
        assert_eq!(latency.p50_micros, 20);
        assert_eq!(latency.p95_micros, 40);
        assert_eq!(latency.max_micros, 40);
    }

    #[test]
    fn latency_window_is_bounded() {
        let metrics = LocalMetrics::new();
        for value in 0..(MAX_LATENCY_SAMPLES + 10) {
            metrics.observe(LATENCY_METRIC, Duration::from_micros(value as u64));
        }

        let latency = metrics.snapshot().latency;

        assert_eq!(latency.samples, (MAX_LATENCY_SAMPLES + 10) as u64);
        assert_eq!(latency.window, MAX_LATENCY_SAMPLES as u64);
        assert_eq!(latency.max_micros, (MAX_LATENCY_SAMPLES + 9) as u64);
    }

    #[test]
    fn evidence_projection_exposes_runtime_percentiles_and_loss_counters() {
        let metrics = LocalMetrics::new();
        for value in [100, 200, 300, 400] {
            metrics.observe(LATENCY_METRIC, Duration::from_micros(value));
        }
        metrics.increment(FAIL_OPEN_METRIC, 2);
        metrics.increment(QUEUE_DROP_METRIC, 3);
        metrics.increment(CLOSE_TIMEOUT_METRIC, 1);

        let evidence = metrics.evidence();

        assert_eq!(evidence.p50_us, 200);
        assert_eq!(evidence.p95_us, 400);
        assert_eq!(evidence.fail_open, 2);
        assert_eq!(evidence.queue_drops, 3);
        assert_eq!(evidence.close_timeouts, 1);
    }

    #[test]
    fn empty_evidence_projection_is_all_zero() {
        assert_eq!(LocalMetrics::new().evidence(), MetricsEvidence::default());
    }

    #[test]
    fn reset_clears_counters_and_window() {
        let metrics = LocalMetrics::new();
        metrics.increment(SUCCESS_METRIC, 1);
        metrics.observe(LATENCY_METRIC, Duration::from_micros(5));
        metrics.reset();

        assert_eq!(metrics.snapshot(), MetricsSnapshot::default());
    }

    #[test]
    fn public_aliases_point_at_the_canonical_core_names() {
        use adpi_core::metric_names;

        assert_eq!(SUCCESS_METRIC, metric_names::HANDSHAKE_SUCCESS_METRIC);
        assert_eq!(FAILURE_METRIC, metric_names::HANDSHAKE_FAILURE_METRIC);
        assert_eq!(LATENCY_METRIC, metric_names::HANDSHAKE_LATENCY_METRIC);
        assert_eq!(FAIL_OPEN_METRIC, metric_names::ADAPTER_FAIL_OPEN_METRIC);
        assert_eq!(STRATEGY_SWITCH_METRIC, metric_names::STRATEGY_SWITCH_METRIC);
        assert_eq!(QUEUE_DROP_METRIC, metric_names::ADAPTER_QUEUE_DROP_METRIC);
    }

    #[test]
    fn clones_share_state_and_fill_typed_fields_from_core_names() {
        use adpi_core::metric_names::{
            ADAPTER_FAIL_OPEN_METRIC as CORE_FAIL_OPEN,
            ADAPTER_QUEUE_DROP_METRIC as CORE_QUEUE_DROP, HANDSHAKE_FAILURE_METRIC as CORE_FAILURE,
            HANDSHAKE_LATENCY_METRIC as CORE_LATENCY, HANDSHAKE_SUCCESS_METRIC as CORE_SUCCESS,
            STRATEGY_SWITCH_METRIC as CORE_SWITCH,
        };

        let metrics = LocalMetrics::new();
        let handle = metrics.clone();

        handle.increment(CORE_SUCCESS, 2);
        handle.increment(CORE_FAILURE, 1);
        handle.increment(CORE_FAIL_OPEN, 1);
        handle.increment(CORE_QUEUE_DROP, 3);
        handle.increment(CORE_SWITCH, 4);
        handle.observe(CORE_LATENCY, Duration::from_micros(90));

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.success, 2);
        assert_eq!(snapshot.failure, 1);
        assert_eq!(snapshot.fail_open, 1);
        assert_eq!(snapshot.queue_drops, 3);
        assert_eq!(snapshot.strategy_switches, 4);
        assert_eq!(snapshot.latency.samples, 1);
        assert_eq!(snapshot.counters.get(CORE_SUCCESS), Some(&2));
        assert_eq!(
            handle.snapshot(),
            snapshot,
            "a clone must observe the same internal state"
        );
    }

    #[test]
    fn telemetry_is_disabled() {
        const _: () = assert!(!TELEMETRY_ENABLED);
    }
}
