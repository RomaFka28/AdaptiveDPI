//! Metrics sink that records counters and durations in memory.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use crate::Metrics;

/// Metrics port that keeps every increment and observation for inspection.
///
/// Counters are aggregated by name in a sorted map, so two replay runs that
/// record the same sequence of events always produce equal snapshots.
///
/// Clones share the same storage: a test can keep a handle after moving the
/// metrics into a pipeline and still read the final counters.
#[derive(Clone, Debug, Default)]
pub struct FakeMetrics {
    counters: Rc<RefCell<BTreeMap<String, u64>>>,
    observations: Rc<RefCell<Vec<(String, Duration)>>>,
}

impl FakeMetrics {
    /// Creates an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the accumulated value of one counter, zero when it never moved.
    #[must_use]
    pub fn counter(&self, metric: &str) -> u64 {
        self.counters.borrow().get(metric).copied().unwrap_or(0)
    }

    /// Returns every counter sorted by name.
    #[must_use]
    pub fn counters(&self) -> BTreeMap<String, u64> {
        self.counters.borrow().clone()
    }

    /// Returns observations in the order they were recorded.
    #[must_use]
    pub fn observations(&self) -> Vec<(String, Duration)> {
        self.observations.borrow().clone()
    }
}

impl Metrics for FakeMetrics {
    fn increment(&self, metric: &str, delta: u64) {
        let mut counters = self.counters.borrow_mut();
        let entry = counters.entry(metric.to_owned()).or_default();
        *entry = entry.saturating_add(delta);
    }

    fn observe(&self, metric: &str, value: Duration) {
        self.observations
            .borrow_mut()
            .push((metric.to_owned(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_by_name_and_observations_keep_their_order() {
        let metrics = FakeMetrics::new();

        metrics.increment("packets", 1);
        metrics.increment("packets", 2);
        metrics.increment("drops", 1);
        metrics.observe("latency", Duration::from_micros(30));
        metrics.observe("latency", Duration::from_micros(10));

        assert_eq!(metrics.counter("packets"), 3);
        assert_eq!(metrics.counter("missing"), 0);
        assert_eq!(
            metrics.counters().into_iter().collect::<Vec<_>>(),
            vec![("drops".to_owned(), 1), ("packets".to_owned(), 3)]
        );
        assert_eq!(
            metrics.observations(),
            vec![
                ("latency".to_owned(), Duration::from_micros(30)),
                ("latency".to_owned(), Duration::from_micros(10)),
            ]
        );
    }

    #[test]
    fn increment_id_forwards_to_the_named_counter() {
        use crate::metric_names::CounterId;

        let metrics = FakeMetrics::new();
        metrics.increment_id(CounterId::Packets, 3);
        metrics.increment_id(CounterId::Packets, 4);

        assert_eq!(
            metrics.counters(),
            BTreeMap::from([(CounterId::Packets.name().to_owned(), 7,)])
        );
    }
}
