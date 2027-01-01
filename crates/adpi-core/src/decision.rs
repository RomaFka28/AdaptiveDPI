//! Конфигурация и результаты чистого packet pipeline.
//!
//! Типы не зависят от Windows, WinDivert или конфигурационного крейта: adapter
//! сервиса преобразует проверенный ConfigBundle в PipelineConfig, а
//! SelectorController (Task 7) реализует Controller, не создавая циклическую
//! зависимость adpi-core → config.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use adpi_model::{PacketRecord, StrategyId};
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
/// Runtime action taken when a captured QUIC Initial matches an allowlisted domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuicAction {
    /// Inject fake Initial datagrams (and optionally fragment the original).
    #[default]
    Fake,
    /// Silently drop the allowlisted QUIC Initial so browsers fall back to TCP.
    Drop,
    /// Drop the allowlisted QUIC Initial and inject an inbound ICMPv4 Port Unreachable.
    IcmpUnreachable,
}

/// Runtime QUIC/UDP pipeline configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPipelineConfig {
    /// Runtime action for allowlisted QUIC Initial datagrams.
    pub action: QuicAction,
    /// Fake Initial parameters: decoy host, TTL and repeat count.
    ///
    /// None keeps UDP/443 direct while the voice branch can still be enabled
    /// from the same UDP configuration.
    pub fake: Option<QuicFakeProfile>,
    /// Domains whose decrypted QUIC SNI may trigger the fake.
    pub allowlist: RuleCandidates,
    /// Split position in bytes of the UDP payload; zero keeps the Initial whole.
    ///
    /// The packet layer validates the value again and falls back to the whole
    /// datagram, so an out-of-range value assembled without configuration
    /// validation cannot distort traffic.
    pub fragment_bytes: u32,
    /// Discord voice fake burst.
    ///
    /// None keeps every voice-port datagram on the direct path. Some(..)
    /// injects fake QUIC-looking datagrams before discovery/STUN packets on
    /// the fixed voice port ranges; media and the original are untouched.
    pub voice: Option<VoiceFakeProfile>,
    /// Optional UDP payload padding increment (in bytes) applied to outbound
    /// voice discovery datagrams after the fake burst. Fail-open on error or
    /// when padding would exceed the default IPv4 MTU.
    pub udplen_increment: Option<usize>,
}

/// Rate-limited configuration for synthetic ICMP Port Unreachable on stuck
/// QUIC/UDP flows (`udp_silence`).
///
/// Only applies to non-voice streaming UDP/443 flows after sustained outbound
/// traffic with no inbound reply. Generation is strictly capped by cooldown and
/// per-flow maximum; failures to build or deliver ICMP always fail open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpSilenceConfig {
    /// Minimum duration without an inbound reply before triggering ICMP.
    pub threshold: Duration,
    /// Minimum outbound packets sent without an inbound reply.
    pub min_outbound_packets: u32,
    /// Minimum interval between consecutive synthetic ICMP packets per flow.
    pub cooldown: Duration,
    /// Maximum synthetic ICMP packets emitted per flow before reset.
    pub max_icmp_per_flow: u32,
}

impl Default for UdpSilenceConfig {
    fn default() -> Self {
        Self {
            threshold: Duration::from_secs(3),
            min_outbound_packets: 3,
            cooldown: Duration::from_secs(5),
            max_icmp_per_flow: 1,
        }
    }
}

impl UdpSilenceConfig {
    /// Clamps durations and packet count to safe non-zero minimums.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.threshold = self.threshold.max(MIN_FLOW_TTL);
        self.min_outbound_packets = self.min_outbound_packets.max(1);
        self.cooldown = self.cooldown.max(MIN_FLOW_TTL);
        self
    }
}
/// Жёсткий предел осмотра потока после первого пакета.
///
/// Значение ограничивает конфигурируемый `max_data_packets`: даже конфиг,
/// обошедший валидацию, не может отложить решение по потоку дальше этого
/// числа клиентских сегментов с данными.
pub const MAX_DATA_PACKETS: u32 = 4_096;

/// Проверенные стратегии pipeline с индексом по стабильному идентификатору.
///
/// Профиль хранится в [`Arc`]: pin и решение потока делят один неизменяемый
/// объект, поэтому горячий путь не копирует [`Strategy`] (позиции split,
/// домен и список доменов). Поиск идёт по [`BTreeMap`], а не линейным
/// перебором: набор стратегий меняется только при сборке конфига и его
/// замене.
///
/// Индекс строится в [`StrategySet::from`] и пересобирается при
/// `push`/`retain`, поэтому он всегда согласован с вектором: внешние поля
/// закрыты.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrategySet {
    entries: Vec<Arc<Strategy>>,
    index: BTreeMap<StrategyId, usize>,
}

impl StrategySet {
    /// Возвращает стратегию по идентификатору за O(log n).
    ///
    /// При дубликате id возвращается первая запись — та же семантика, что был
    /// у линейного поиска.
    #[must_use]
    pub fn get(&self, id: &StrategyId) -> Option<&Arc<Strategy>> {
        let position = *self.index.get(id)?;
        self.entries.get(position)
    }

    /// Итерирует стратегии в порядке конфигурации.
    pub fn iter(&self) -> std::slice::Iter<'_, Arc<Strategy>> {
        self.entries.iter()
    }

    /// Число стратегий в наборе.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Истинно, если набор пуст.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Истинно, если в наборе есть хотя бы одна стратегия `syndata`.
    #[must_use]
    pub fn has_syndata(&self) -> bool {
        self.entries.iter().any(|strategy| {
            matches!(
                strategy.profile,
                adpi_strategies::StrategyProfile::SynData(_)
            )
        })
    }

    /// Добавляет стратегию, не меняя уже записанную позицию дубликата id.
    pub fn push(&mut self, strategy: Arc<Strategy>) {
        let position = self.entries.len();
        self.index.entry(strategy.id.clone()).or_insert(position);
        self.entries.push(strategy);
    }

    /// Оставляет стратегии, для которых `keep` вернул true, и пересобирает
    /// индекс.
    pub fn retain(&mut self, keep: impl FnMut(&Arc<Strategy>) -> bool) {
        self.entries.retain(keep);
        self.rebuild_index();
    }

    /// Пересобирает индекс по текущему вектору.
    ///
    /// Вызывается после любого изменения набора; [`PipelineConfig::sanitized`]
    /// делает это ещё раз, чтобы индекс гарантированно соответствовал
    /// конфигу, который получил pipeline.
    pub(crate) fn rebuild_index(&mut self) {
        self.index.clear();
        for (position, strategy) in self.entries.iter().enumerate() {
            self.index.entry(strategy.id.clone()).or_insert(position);
        }
    }
}

impl From<Vec<Strategy>> for StrategySet {
    fn from(strategies: Vec<Strategy>) -> Self {
        let mut set = Self::default();
        for strategy in strategies {
            set.push(Arc::new(strategy));
        }
        set
    }
}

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
    ///
    /// Профили общие (`Arc`) и проиндексированы по id: решение потока не
    /// копирует `Strategy` и не перебирает набор.
    pub strategies: StrategySet,
    /// Opt-in UDP/QUIC handling, disabled by default.
    ///
    /// None keeps every UDP datagram on the original direct path; that is
    /// the built-in default. The shipped `service.toml` builds `Some(..)`
    /// for the voice branch alone, so the shipped configuration is not
    /// `None`. `Some(..)` enables the narrow outbound UDP/443 Initial
    /// branch, the Discord voice fake burst, or both; the TCP path is
    /// unchanged.
    pub quic: Option<QuicPipelineConfig>,
    /// Opt-in upper bound for an observed TLS handshake outcome.
    ///
    /// Some(..) shortens the staleness threshold for observed TLS pins only:
    /// such a pin is anchored at its first ClientHello, so a black-holed
    /// handshake records Timeout and releases the pin after this bound instead
    /// of waiting for `flow_ttl`. HTTP pins and pin release keep using
    /// `flow_ttl`; a capacity sweep that reaps an observed pin applies the
    /// same shorter bound. After the Timeout the flow is marked direct for the
    /// whole `flow_ttl`: later packets of that five-tuple are forwarded without
    /// a decision, and only a new flow or a new SYN with a different origin
    /// re-decides. A genuinely slow server above the timeout is counted as a
    /// failure, which is why the knob is opt-in and clamped to `flow_ttl`.
    /// None keeps the previous behaviour.
    pub handshake_outcome_timeout: Option<Duration>,
    /// Opt-in RST protection: drops inbound TCP RST packets on classified IPv4
    /// flows when the TTL proves an on-path DPI injector (`RstOrigin::Injector`).
    ///
    /// Disabled by default so inbound packets remain strictly observed and
    /// forwarded unless explicitly enabled.
    pub drop_injected_rst: bool,
    /// Opt-in rate-limited synthetic ICMPv4 Port Unreachable for silent
    /// non-voice QUIC/UDP flows (`udp_silence`).
    pub udp_silence: Option<UdpSilenceConfig>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            flow_capacity: 4_096,
            flow_ttl: Duration::from_secs(120),
            handshake_capacity: DEFAULT_HANDSHAKE_CAPACITY,
            handshake_budget: Duration::from_millis(5),
            max_data_packets: 0,
            strategies: vec![Strategy::direct()].into(),
            quic: None,
            handshake_outcome_timeout: None,
            drop_injected_rst: false,
            udp_silence: None,
        }
    }
}

impl PipelineConfig {
    /// Возвращает стратегию по стабильному идентификатору.
    ///
    /// Профиль отдаётся как [`Arc`]: вызывающий не копирует `Strategy`, а
    /// делит неизменяемый объект с реестром и pin-снимком.
    #[must_use]
    pub fn strategy(&self, id: &StrategyId) -> Option<&Arc<Strategy>> {
        self.strategies.get(id)
    }

    /// Нормализует значения, которые иначе отключили бы классификацию.
    ///
    /// Нулевые capacity остаются документированным режимом «не отслеживать
    /// поток» / «не привязывать handshake», нулевой TTL заменяется
    /// [`MIN_FLOW_TTL`], чрезмерные capacity ограничиваются безопасным
    /// потолком.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        // Индекс уже построен конструктором набора; повторная сборка здесь
        // привязывает инвариант к тому же месту, где нормализуется конфиг.
        self.strategies.rebuild_index();
        self.flow_capacity = self.flow_capacity.min(MAX_FLOW_CAPACITY);
        self.handshake_capacity = self.handshake_capacity.min(MAX_HANDSHAKE_CAPACITY);
        self.max_data_packets = self.max_data_packets.min(MAX_DATA_PACKETS);
        self.flow_ttl = self.flow_ttl.max(MIN_FLOW_TTL);
        self.udp_silence = self.udp_silence.map(UdpSilenceConfig::sanitized);
        // The shortened outcome bound may only tighten the pin lifetime, never
        // extend it or collapse to zero: both would change the documented
        // flow_ttl contract for a config that bypassed validation.
        self.handshake_outcome_timeout = self
            .handshake_outcome_timeout
            .map(|timeout| timeout.max(MIN_FLOW_TTL).min(self.flow_ttl));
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
    /// Пакет намеренно отброшен политикой (например, быстрый отбой QUIC для allowlist).
    Dropped,
    /// Источник штатно завершился или pipeline остановлен.
    Shutdown,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(id: &str, split_at: usize) -> Strategy {
        Strategy::tcp_split(StrategyId::new(id), split_at).expect("valid split profile")
    }

    #[test]
    fn strategy_lookup_goes_through_the_id_index() {
        let ids: Vec<StrategyId> = (0..64)
            .map(|index| StrategyId::new(format!("s{index}")))
            .collect();
        let set: StrategySet = ids
            .iter()
            .enumerate()
            .map(|(position, id)| split(id.as_str(), position + 1))
            .collect::<Vec<_>>()
            .into();

        assert_eq!(set.len(), ids.len());
        assert_eq!(
            set.index.len(),
            ids.len(),
            "the id index covers every configured strategy"
        );
        for (position, id) in ids.iter().enumerate() {
            assert_eq!(
                set.index.get(id),
                Some(&position),
                "the index records the entry position instead of a scan"
            );
            let found = set.get(id).expect("indexed strategy");
            assert!(
                Arc::ptr_eq(found, &set.entries[position]),
                "lookup returns the shared entry the index points at"
            );
        }
        assert!(set.get(&StrategyId::new("absent")).is_none());
    }

    #[test]
    fn a_duplicate_id_resolves_to_the_first_entry_like_the_linear_scan() {
        let id = StrategyId::new("split");
        let first = split("split", 1);
        let second = split("split", 5);
        let config = PipelineConfig {
            strategies: vec![first.clone(), second].into(),
            ..PipelineConfig::default()
        };

        let found = config.strategy(&id).expect("first duplicate wins");
        assert_eq!(**found, first);
        assert_eq!(config.strategies.len(), 2);
    }

    #[test]
    fn retain_rebuilds_the_index_and_keeps_the_remaining_entries_addressable() {
        let mut set: StrategySet = vec![split("a", 1), split("b", 2), split("c", 3)].into();
        set.retain(|strategy| strategy.id != StrategyId::new("b"));

        assert_eq!(set.len(), 2);
        assert!(set.get(&StrategyId::new("b")).is_none());
        assert_eq!(set.index.get(&StrategyId::new("c")), Some(&1));
        assert!(Arc::ptr_eq(
            set.get(&StrategyId::new("c")).expect("c survives"),
            &set.entries[1]
        ));

        set.push(Arc::new(split("d", 4)));
        assert_eq!(set.index.get(&StrategyId::new("d")), Some(&2));
    }

    #[test]
    fn sanitized_keeps_the_index_consistent() {
        let config = PipelineConfig {
            strategies: vec![split("a", 1), split("b", 2)].into(),
            ..PipelineConfig::default()
        }
        .sanitized();

        assert_eq!(
            config.strategy(&StrategyId::new("b")).map(|s| s.id.clone()),
            Some(StrategyId::new("b"))
        );
        assert_eq!(config.strategies.index.len(), config.strategies.len());
    }
}
