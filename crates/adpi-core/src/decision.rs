//! Конфигурация и результаты чистого packet pipeline.
//!
//! Типы не зависят от Windows, WinDivert или конфигурационного крейта: adapter
//! сервиса преобразует проверенный ConfigBundle в PipelineConfig, а Table 7
//! реализует Controller, не создавая циклическую зависимость adpi-core → config.

use std::time::Duration;

use adpi_model::PacketRecord;
use adpi_strategies::{Strategy, TransformPlan};

/// Настройки одного pure pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Максимальное число одновременно отслеживаемых потоков.
    pub flow_capacity: usize,
    /// Idle TTL записи потока.
    pub flow_ttl: Duration,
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
