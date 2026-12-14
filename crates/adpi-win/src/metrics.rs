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
//!
//! Счётчики горячего пути хранятся в фиксированном массиве атомиков: инкремент
//! не берёт мьютекс и не размещает имя. Мьютекс защищает только карту
//! незнакомых и диагностических имён и окно задержки, поэтому пакетный путь
//! его не касается.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use adpi_core::metric_names::CounterId;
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

/// Состояние за мьютексом: незнакомые счётчики и окно задержки.
#[derive(Debug, Default)]
struct MetricsState {
    /// Имена, для которых нет [`CounterId`]: диагностика и чужие счётчики.
    extras: BTreeMap<String, u64>,
    samples: u64,
    window: VecDeque<Duration>,
}

/// Локальный sink метрик, реализующий порт [`Metrics`].
///
/// Счётчики горячего пути — это массив атомиков фиксированного размера:
/// `increment_id` делает один `fetch_add` без мьютекса и без размещения имени.
/// Мьютекс остаётся только у карты незнакомых имён и окна задержки, поэтому
/// пакетный путь в него не заходит.
///
/// Клоны разделяют одно состояние: сервис может сохранить handle и позже
/// отдать его pipeline, а `status` увидит те же счётчики.
#[derive(Clone, Debug)]
pub struct LocalMetrics {
    counters: Arc<[AtomicU64; CounterId::COUNT]>,
    /// Был ли счётчик хоть раз инкрементирован, в том числе с delta = 0.
    ///
    /// Снимок сохраняет прежнюю семантику карты: имя появляется в counters
    /// только после первого инкремента, а не как заготовка на все варианты.
    touched: Arc<[AtomicBool; CounterId::COUNT]>,
    state: Arc<Mutex<MetricsState>>,
}

impl Default for LocalMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalMetrics {
    /// Создаёт пустой sink.
    #[must_use]
    pub fn new() -> Self {
        Self {
            counters: Arc::new(std::array::from_fn(|_| AtomicU64::new(0))),
            touched: Arc::new(std::array::from_fn(|_| AtomicBool::new(false))),
            state: Arc::new(Mutex::new(MetricsState::default())),
        }
    }

    /// Возвращает согласованный снимок счётчиков и задержек.
    ///
    /// Счётчики читаются из атомиков, карта незнакомых имён и окно — под
    /// коротким lock, который отпускается до сортировки.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let (mut counters, samples, mut sorted) = {
            let state = self.lock();
            (
                state.extras.clone(),
                state.samples,
                state.window.iter().copied().collect::<Vec<_>>(),
            )
        };
        for id in CounterId::ALL {
            // `add` publishes the value with a release store of the touched
            // flag and `was_incremented` reads it with acquire, so observing the
            // flag guarantees the first delta is visible. Reading the flag
            // first is what keeps a concurrent increment from being published
            // as a named zero.
            if self.was_incremented(id) {
                counters.insert(id.name().to_owned(), self.value(id));
            }
        }
        sorted.sort_unstable();
        let max = sorted.last().copied().unwrap_or_default();

        MetricsSnapshot {
            success: counter(&counters, SUCCESS_METRIC),
            failure: counter(&counters, FAILURE_METRIC),
            fail_open: counter(&counters, FAIL_OPEN_METRIC),
            queue_drops: counter(&counters, QUEUE_DROP_METRIC),
            strategy_switches: counter(&counters, STRATEGY_SWITCH_METRIC),
            latency: LatencySnapshot {
                samples,
                window: u64::try_from(sorted.len()).unwrap_or(u64::MAX),
                p50_micros: micros(percentile(&sorted, 50)),
                p95_micros: micros(percentile(&sorted, 95)),
                max_micros: micros(max),
            },
            counters,
        }
    }

    /// Возвращает плоскую evidence-проекцию текущего снимка.
    ///
    /// Проекция строится из одного вызова [`Self::snapshot`], поэтому p50/p95
    /// и счётчики относятся к одному и тому же моменту. Поля p50_us/p95_us —
    /// те же значения, что p50_micros/p95_micros в status.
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
    ///
    /// A manual reset is not atomic with concurrent increments: the value and
    /// its touched flag are two words, so an increment landing between them
    /// can be lost or read back as zero. Nothing may treat the snapshot right
    /// after a reset as a barrier.
    pub fn reset(&self) {
        for slot in self.counters.iter() {
            slot.store(0, Ordering::Relaxed);
        }
        for slot in self.touched.iter() {
            slot.store(false, Ordering::Relaxed);
        }
        *self.lock() = MetricsState::default();
    }

    /// Прибавляет delta к счётчику горячего пути.
    fn add(&self, id: CounterId, delta: u64) {
        // `fetch_add` wraps instead of saturating: the hot path must stay one
        // instruction and 2^64 increments of one counter is unreachable.
        // Unknown names keep the saturating map below.
        if let Some(slot) = self.counters.get(id as usize) {
            slot.fetch_add(delta, Ordering::Relaxed);
            if let Some(touched) = self.touched.get(id as usize) {
                // Release pairs with the acquire load in `was_incremented`, so
                // the flag makes the increment above visible to a snapshot on
                // every target, not only on x86 TSO.
                touched.store(true, Ordering::Release);
            }
            return;
        }
        // A variant that is missing from `CounterId::ALL` must neither panic
        // nor disappear: index by name in the extras map instead.
        let mut state = self.lock();
        if let Some(entry) = state.extras.get_mut(id.name()) {
            *entry = entry.saturating_add(delta);
        } else {
            state.extras.insert(id.name().to_owned(), delta);
        }
    }

    fn value(&self, id: CounterId) -> u64 {
        self.counters
            .get(id as usize)
            .map_or(0, |slot| slot.load(Ordering::Relaxed))
    }

    fn was_incremented(&self, id: CounterId) -> bool {
        self.touched
            .get(id as usize)
            .is_some_and(|slot| slot.load(Ordering::Acquire))
    }

    fn lock(&self) -> MutexGuard<'_, MetricsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Metrics for LocalMetrics {
    fn increment(&self, metric: &str, delta: u64) {
        // Горячее имя приходит строкой только от редких вызывающих; пакетный
        // путь использует increment_id и этот поиск не оплачивает.
        if let Some(id) = CounterId::from_name(metric) {
            self.add(id, delta);
            return;
        }
        let mut state = self.lock();
        if let Some(entry) = state.extras.get_mut(metric) {
            *entry = entry.saturating_add(delta);
        } else {
            state.extras.insert(metric.to_owned(), delta);
        }
    }

    fn increment_id(&self, id: CounterId, delta: u64) {
        self.add(id, delta);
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

    /// Scripted sequence used by the before/after snapshot comparison.
    const SCRIPT: [(&str, u64); 8] = [
        ("pipeline.packets", 3),
        ("pipeline.direct", 2),
        ("pipeline.sink_errors", 0),
        ("pipeline.delivery.dropped", 4),
        ("adapter.queue_drops", 5),
        ("handshake.success", 2),
        ("pipeline.diagnostic.custom", 5),
        ("pipeline.diagnostic.custom", 0),
    ];

    #[test]
    fn id_and_name_paths_produce_the_same_snapshot() {
        // by_name is the previous implementation: every caller had only a
        // string. by_id is the new hot path. Names and values must match.
        let by_id = LocalMetrics::new();
        let by_name = LocalMetrics::new();
        for (name, delta) in SCRIPT {
            match CounterId::from_name(name) {
                Some(id) => by_id.increment_id(id, delta),
                None => by_id.increment(name, delta),
            }
            by_name.increment(name, delta);
        }

        assert_eq!(by_id.snapshot().counters, by_name.snapshot().counters);
    }

    #[test]
    fn zero_delta_creates_an_entry_and_untouched_counters_stay_out() {
        let metrics = LocalMetrics::new();
        for (name, delta) in SCRIPT {
            match CounterId::from_name(name) {
                Some(id) => metrics.increment_id(id, delta),
                None => metrics.increment(name, delta),
            }
        }

        let snapshot = metrics.snapshot();

        assert_eq!(
            snapshot.counters.get(CounterId::SinkErrors.name()),
            Some(&0),
            "a zero-delta increment must still create the entry"
        );
        assert_eq!(snapshot.counters.get("pipeline.packets"), Some(&3));
        assert_eq!(snapshot.counters.get("adapter.queue_drops"), Some(&5));
        assert!(
            !snapshot.counters.contains_key(CounterId::Failure.name()),
            "a counter that was never incremented stays out of the snapshot"
        );
    }

    #[test]
    fn a_concurrent_increment_never_publishes_a_named_zero() {
        let metrics = LocalMetrics::new();
        let writer = metrics.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..20_000 {
                writer.increment_id(CounterId::Packets, 1);
            }
        });
        // Wait for the first increment so the assertion below is not skipped
        // just because the writer was scheduled late.
        while metrics.value(CounterId::Packets) == 0 {
            std::hint::spin_loop();
        }
        let mut observed = 0_u32;
        for _ in 0..2_000 {
            let snapshot = metrics.snapshot();
            if let Some(value) = snapshot.counters.get(CounterId::Packets.name()) {
                assert!(*value > 0, "a published counter must never be zero");
                observed += 1;
            }
        }
        assert!(observed > 0, "the snapshot must have observed the counter");
        handle.join().expect("writer thread");
    }

    #[test]
    fn unknown_names_stay_in_the_snapshot_alongside_atomic_counters() {
        let metrics = LocalMetrics::new();
        metrics.increment_id(CounterId::Packets, 2);
        metrics.increment("custom.diagnostic", 5);
        metrics.increment(LOST_PACKET_METRIC, 3);

        let snapshot = metrics.snapshot();

        assert_eq!(snapshot.counters.get("custom.diagnostic"), Some(&5));
        assert_eq!(snapshot.counters.get(LOST_PACKET_METRIC), Some(&3));
        assert_eq!(snapshot.counters.get(CounterId::Packets.name()), Some(&2));
    }

    #[test]
    fn four_threads_increment_each_hot_counter_exactly_ten_thousand_times() {
        const THREADS: u64 = 4;
        const PER_THREAD: u64 = 10_000;
        let ids = [
            CounterId::Packets,
            CounterId::Direct,
            CounterId::SinkErrors,
            CounterId::UdpCaptured,
        ];
        let metrics = LocalMetrics::new();

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..PER_THREAD {
                        for id in ids {
                            metrics.increment_id(id, 1);
                        }
                    }
                });
            }
        });

        let snapshot = metrics.snapshot();
        for id in ids {
            assert_eq!(
                snapshot.counters.get(id.name()),
                Some(&(THREADS * PER_THREAD)),
                "{} lost an increment",
                id.name()
            );
        }
    }
}
