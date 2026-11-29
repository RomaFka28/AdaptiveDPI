//! Canonical metric names are the single source of truth for every producer.

use adpi_core::metric_names::{
    ADAPTER_FAIL_OPEN_METRIC, ADAPTER_QUEUE_DROP_METRIC, HANDSHAKE_FAILURE_METRIC,
    HANDSHAKE_LATENCY_METRIC, HANDSHAKE_SUCCESS_METRIC, STRATEGY_SWITCH_METRIC,
};

#[test]
fn canonical_metric_names_are_stable_wire_values() {
    assert_eq!(HANDSHAKE_SUCCESS_METRIC, "handshake.success");
    assert_eq!(HANDSHAKE_FAILURE_METRIC, "handshake.failure");
    assert_eq!(HANDSHAKE_LATENCY_METRIC, "handshake.latency");
    assert_eq!(ADAPTER_FAIL_OPEN_METRIC, "adapter.fail_open");
    assert_eq!(STRATEGY_SWITCH_METRIC, "strategy.switches");
    assert_eq!(ADAPTER_QUEUE_DROP_METRIC, "adapter.queue_drops");
}

#[test]
fn canonical_metric_names_are_reexported_at_the_crate_root() {
    assert_eq!(
        adpi_core::HANDSHAKE_SUCCESS_METRIC,
        HANDSHAKE_SUCCESS_METRIC
    );
    assert_eq!(
        adpi_core::HANDSHAKE_FAILURE_METRIC,
        HANDSHAKE_FAILURE_METRIC
    );
    assert_eq!(
        adpi_core::HANDSHAKE_LATENCY_METRIC,
        HANDSHAKE_LATENCY_METRIC
    );
    assert_eq!(
        adpi_core::ADAPTER_FAIL_OPEN_METRIC,
        ADAPTER_FAIL_OPEN_METRIC
    );
    assert_eq!(adpi_core::STRATEGY_SWITCH_METRIC, STRATEGY_SWITCH_METRIC);
    assert_eq!(
        adpi_core::ADAPTER_QUEUE_DROP_METRIC,
        ADAPTER_QUEUE_DROP_METRIC
    );
}
