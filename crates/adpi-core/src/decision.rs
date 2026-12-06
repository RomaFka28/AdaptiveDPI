//! Конфигурация и результаты чистого packet pipeline.
//!
//! Типы не зависят от Windows, WinDivert или конфигурационного крейта: adapter
//! сервиса преобразует проверенный ConfigBundle в PipelineConfig, а
//! SelectorController (Task 7) реализует Controller, не создавая циклическую
//! зависимость adpi-core → config.

use std::time::Duration;

use adpi_model::PacketRecord;
use adpi_strategies::{QuicFakeProfile, Strategy, TransformPlan, VoiceFakeProfile};

use crate::rules::RuleCandidates;

/// Жёсткий предел одновременно привязанных handshake по умолчанию.
///
/// Значение совпадает с `DEFAULT_FLOW_CAPACITY`: при настройках по умолчанию
/// поведение не меняется.
pub const DEFAULT_HANDSHAKE_CAPACITY: usize = 4_096;

/// Минимальный idle TTL записи потока.
///
/// Нулевой TTL истёк бы сразу после создания записи и отключил бы
/// классификацию целиком; `sanitized` заменяет ноль этим значением.
pub const MIN_FLOW_TTL: Duration = Duration::from_millis(1);

/// Верхняя граница числа одновременно отслеживаемых потоков.
///
/// Защищает таблицу от значения, при котором всплеск соединений мог бы
/// удержать неограниченное число записей.
pub const MAX_FLOW_CAPACITY: usize = 65_536;

/// Верхняя граница одновременно привязанных handshake.
pub const MAX_HANDSHAKE_CAPACITY: usize = 65_536;

/// Opt-in QUIC handling for captured outbound UDP/443 datagrams.
///
/// The allowlist is the same compiled rule set the TCP selector receives, so a
/// domain allowed by an exact or wildcard rule enables the UDP decoy without a
/// second configuration language. A missing entry never widens behaviour: the
/// datagram stays direct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPipelineConfig {
    /// Fake Initial parameters: decoy host, TTL and repeat count.
    ///
    /// None keeps UDP/443 direct while the voice branch can still be enabled
    /// from the same opt-in UDP configuration.
    pub fake: Option<QuicFakeProfile>,
    /// Domains whose decrypted QUIC SNI may trigger the fake.
    pub allowlist: RuleCandidates,
    /// Split position in bytes of the UDP payload; zero keeps the Initial whole.
    ///
    /// The packet layer validates the value again and falls back to the whole
    /// datagram, so an out-of-range value assembled without configuration
    /// validation cannot distort traffic.
    pub fragment_bytes: u32,
    /// Opt-in Discord voice fake burst.
    ///
    /// None keeps every voice-port datagram on the direct path. Some(..)
    /// injects fake QUIC-looking datagrams before discovery/STUN packets on
    /// the fixed voice port ranges; media and the original are untouched.
    pub voice: Option<VoiceFakeProfile>,
}
/// Жёсткий предел осмотра потока после первого пакета.
///
/// Значение ограничивает конфигурируемый `max_data_packets`: даже конфиг,
/// обошедший валидацию, не может отложить решение по потоку дальше этого
/// числа клиентских сегментов с данными.
pub const MAX_DATA_PACKETS: u32 = 4_096;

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
    /// Максимум клиентских TCP-сегментов с данными на поток.
    ///
    /// После этого числа пакетов уже решённый поток уходит direct без
    /// классификации, resolver и стратегии: долгая загрузка не платит за
    /// разбор каждого сегмента. Ноль означает «без ограничения» и сохраняет
    /// прежнее поведение; значение ограничено [`MAX_DATA_PACKETS`].
    pub max_data_packets: u32,
    /// Проверенные стратегии, доступные для выбора controller.
    pub strategies: Vec<Strategy>,
    /// Opt-in UDP/QUIC handling, disabled by default.
    ///
    /// None keeps every UDP datagram on the original direct path, which is the
    /// shipped configuration. Some(..) enables only the narrow outbound UDP/443
    /// Initial branch; the TCP path is unchanged.
    pub quic: Option<QuicPipelineConfig>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            flow_capacity: 4_096,
            flow_ttl: Duration::from_secs(120),
            handshake_capacity: DEFAULT_HANDSHAKE_CAPACITY,
            handshake_budget: Duration::from_millis(5),
            max_data_packets: 0,
            strategies: vec![Strategy::direct()],
            quic: None,
        }
    }
}

impl PipelineConfig {
    /// Возвращает стратегию по стабильному идентификатору.
    #[must_use]
    pub fn strategy(&self, id: &adpi_model::StrategyId) -> Option<&Strategy> {
        self.strategies.iter().find(|strategy| &strategy.id == id)
    }

    /// Нормализует значения, которые иначе отключили бы классификацию.
    ///
    /// Нулевые capacity остаются документированным режимом «не отслеживать
    /// поток» / «не привязывать handshake», нулевой TTL заменяется
    /// [`MIN_FLOW_TTL`], чрезмерные capacity ограничиваются безопасным
    /// потолком.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.flow_capacity = self.flow_capacity.min(MAX_FLOW_CAPACITY);
        self.handshake_capacity = self.handshake_capacity.min(MAX_HANDSHAKE_CAPACITY);
        self.max_data_packets = self.max_data_packets.min(MAX_DATA_PACKETS);
        self.flow_ttl = self.flow_ttl.max(MIN_FLOW_TTL);
        self
    }
}

/// Результат обработки одного захваченного пакета.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PipelineStep {
    /// Пакет отправлен без изменений.
    Forwarded(PacketRecord),
    /// Стратегия создала и отправила план преобразования.
    Injected(TransformPlan),
    /// Пакет удержан для пересборки ClientHello; отправлять ничего не нужно.
    ///
    /// Вызывающий продолжает цикл: следующий вызов run_next либо отдаст
    /// готовый пакет из внутренней FIFO, либо прочитает источник.
    Held,
    /// Источник штатно завершился или pipeline остановлен.
    Shutdown,
}
