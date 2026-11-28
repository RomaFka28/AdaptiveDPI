//! Стратегия Direct: пакет уходит без изменений.

use adpi_packet::PacketView;

use crate::plan::TransformPlan;

/// Строит fail-open план для любого пакета.
pub(crate) fn apply(packet: &PacketView<'_>) -> TransformPlan {
    TransformPlan::direct_view(packet)
}
