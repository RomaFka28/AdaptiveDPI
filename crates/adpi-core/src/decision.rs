//! Конфигурация и результаты чистого packet pipeline.
//!
//! Типы не зависят от Windows, WinDivert или конфигурационного крейта: adapter
//! сервиса преобразует проверенный ConfigBundle в PipelineConfig, а Table 7
//! реализует Controller, не создавая циклическую зависимость adpi-core → config.

use std::time::Duration;

use adpi_model::PacketRecord;
use adpi_strategies::{Strategy, TransformPlan};

/// Жёсткий предел одновременно привязанных handshake по умолчанию.
///
/// Значение совпадает с `DEFAULT_FLOW_CAPACITY`: при настройках по умолчанию
/// поведение не меняется.
pub const DEFAULT_HANDSHAKE_CAPACITY: usize = 4_096;

/// Настройки одного pure pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Максимальное число одновременно отслеживаемых потоков.
    pub flow_capacity: usize,
    /// Idle TTL записи потока.
    pub flow_ttl: Duration,
    /// Жёсткий предел одновременно привязанных handshake.
    ///
    /// Действует независимо от flow_capacity и дополнительно ограничивается
    /// им: эффективный предел — min(handshake_capacity, flow_capacity). Ноль
    /// означает «не привязывать handshake вовсе»: классифицированные потоки
    /// идут direct. Предел не даёт неограниченно удерживать pins при всплеске
    /// соединений.
    pub handshake_capacity: usize,
    /// Бюджет только классификации; transform/sink измеряются адаптером отдельно.
    pub handshake_budget: Duration,
    /// Проверенные стратегии, доступные для выбора controller.
    pub strategies: Vec<Strategy>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            flow_capacity: 4_096,
            flow_ttl: Duration::from_secs(120),
            handshake_capacity: DEFAULT_HANDSHAKE_CAPACITY,
            handshake_budget: Duration::from_millis(5),
            strategies: vec![Strategy::direct()],
        }
    }
}

impl PipelineConfig {
    /// Возвращает стратегию по стабильному идентификатору.
    #[must_use]
    pub fn strategy(&self, id: &adpi_model::StrategyId) -> Option<&Strategy> {
        self.strategies.iter().find(|strategy| &strategy.id == id)
    }
}

/// Результат обработки одного захваченного пакета.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PipelineStep {
    /// Пакет отправлен без изменений.
    Forwarded(PacketRecord),
    /// Стратегия создала и отправила план преобразования.
    Injected(TransformPlan),
    /// Источник штатно завершился или pipeline остановлен.
    Shutdown,
}
