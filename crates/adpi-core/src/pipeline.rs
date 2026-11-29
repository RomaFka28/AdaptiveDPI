//! Сквозной pure pipeline: capture → classify → policy → transform → sink.
//!
//! Любая ошибка классификации, политики или преобразования оставляет исходный
//! пакет без изменений. Pipeline не знает о Windows, драйвере, сети и времени
//! ожидания: все порты приходят из traits, поэтому тесты полностью детерминированы.
//!
//! Классификация может собрать домен из нескольких TCP-сегментов, но
//! преобразование этого не поддерживает: все MVP-стратегии требуют полного
//! TLS ClientHello или HTTP request head в одном захваченном сегменте. Такой
//! поток уходит direct с причиной transform_unavailable_reassembled, чтобы
//! ограничение было видно в аудите и метриках, а не выглядело ошибкой стратегии.
//!
//! Новый SYN с другим ISN на переиспользованном пятикортеже считается новым
//! соединением: запись flow, pin селектора и sticky-direct сбрасываются до
//! классификации. Ретрансмиссия SYN с тем же ISN состояние сохраняет.
//!
//! Кэш resolver — резервный источник и применяется только к первому сегменту
//! данных, пока не начата пересборка. IP-литерал в Host или SNI и недоступный
//! wall clock исключают fallback: явный адрес важнее кэша, а без времени
//! свежесть записи неизвестна.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;

use adpi_model::{
    AuditCategory, AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketDirection,
    PacketRecord, StrategyId,
};
use adpi_packet::PacketView;
use adpi_strategies::{OutPacket, TransformPlan};

use crate::classify::{classify_by_ip_at, segment_outcome, SegmentOutcome, HTTP_PORT, TLS_PORT};
pub use crate::decision::{PipelineConfig, PipelineStep};
use crate::flow_table::{FlowEntry, FlowTable, FlowTableConfig, FlowUpdate};
use crate::traits::{Clock, Controller, DomainResolver, Metrics, PacketSink, PacketSource};

/// Внутренняя ошибка одной отправки: отказ sink или его паника.
enum DeliveryError<SinkError> {
    /// Sink вернул ошибку.
    Failed(SinkError),
    /// Sink запаниковал; значение ошибки недоступно.
    Panicked,
}

/// Причина аудита: стратегия не изменила пакет и он ушёл direct.
pub const REASON_TRANSFORM_FAIL_OPEN: &str = "transform_fail_open";
/// Причина аудита: sink не принял результат преобразования.
pub const REASON_TRANSFORM_SINK_ERROR: &str = "transform_sink_error";
/// Причина аудита: домен получен пересборкой, преобразование недоступно.
pub const REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED: &str = "transform_unavailable_reassembled";
/// Причина аудита: стратегия применена.
pub const REASON_STRATEGY_APPLIED: &str = "strategy_applied";
/// Причина аудита: стратегия применена как ограниченная проба.
pub const REASON_STRATEGY_PROBE: &str = "strategy_probe";
/// Причина аудита: sink закрылся во время отправки преобразования.
pub const REASON_TRANSFORM_SHUTDOWN: &str = "transform_shutdown";
/// Счётчик ошибок источника.
pub const METRIC_SOURCE_ERRORS: &str = "pipeline.source_errors";

/// Счётчик обработанных захваченных пакетов.
pub const METRIC_PACKETS: &str = "pipeline.packets";
/// Счётчик пакетов, отправленных без изменений.
pub const METRIC_DIRECT: &str = "pipeline.direct";
/// Счётчик применённых планов преобразования.
pub const METRIC_INJECTED: &str = "pipeline.injected";
/// Счётчик ошибок sink.
pub const METRIC_SINK_ERRORS: &str = "pipeline.sink_errors";
/// Счётчик паник sink; пакет при этом не теряется молча.
pub const METRIC_SINK_PANICS: &str = "pipeline.sink_panics";
/// Счётчик паник clock.
pub const METRIC_CLOCK_ERRORS: &str = "pipeline.clock_errors";
/// Счётчик ошибок разбора захваченного пакета.
pub const METRIC_PARSE_ERRORS: &str = "pipeline.parse_errors";
/// Счётчик пакетов, отправленных direct из-за sticky-решения потока.
pub const METRIC_STICKY_DIRECT: &str = "pipeline.sticky_direct";
/// Счётчик переполнения таблицы потоков.
pub const METRIC_FLOW_OVERFLOW: &str = "pipeline.flow_overflow";
/// Счётчик превышений бюджета классификации.
pub const METRIC_TIME_BUDGET_EXCEEDED: &str = "pipeline.time_budget_exceeded";
/// Счётчик отказов привязать handshake из-за жёсткого предела.
pub const METRIC_HANDSHAKE_OVERFLOW: &str = "pipeline.handshake_overflow";
/// Счётчик решений controller со ссылкой на отсутствующую стратегию.
pub const METRIC_UNKNOWN_STRATEGY: &str = "pipeline.unknown_strategy";
/// Счётчик сбросов живого пятикортежа новым SYN с другим ISN.
pub const METRIC_FLOW_REUSE: &str = "pipeline.flow_reuse";
/// Суммарный счётчик fail-open доставок.
///
/// Считает только те пакеты, которые ушли direct потому, что преобразование
/// не удалось или недоступно. Осознанный direct (maintenance, нет домена,
/// прямой вердикт policy, timeout, переполнение) сюда не входит: его видно по
/// METRIC_DIRECT без роста fail-open счётчиков.
pub const METRIC_FAIL_OPEN: &str = "pipeline.fail_open";
/// Fail-open из-за того, что стратегия вернула неизменённый пакет.
pub const METRIC_FAIL_OPEN_TRANSFORM: &str = "pipeline.fail_open.transform";
/// Fail-open из-за ошибки или паники sink.
pub const METRIC_FAIL_OPEN_SINK: &str = "pipeline.fail_open.sink";
/// Fail-open из-за недоступности преобразования после пересборки.
pub const METRIC_FAIL_OPEN_REASSEMBLED: &str = "pipeline.fail_open.reassembled";

/// Степень доставки перед ошибкой sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkDelivery {
    /// Не доставлен ни original, ни реальный output.
    None,
    /// Доставлено указанное число реальных outputs до ошибки.
    Partial(usize),
}

/// Ошибка capture/sink.
#[derive(Debug)]
pub enum PipelineError<SourceError, SinkError> {
    /// Источник не смог доставить пакет; захваченного пакета нет.
    Source(SourceError),
    /// Sink не принял пакет; delivery показывает, что уже ушло в сеть.
    Sink {
        /// Исходная ошибка sink.
        error: SinkError,
        /// Фактически доставленные реальные пакеты.
        delivery: SinkDelivery,
    },
    /// Sink запаниковал: доставка не подтверждена, но pipeline не развернулся.
    ///
    /// Отдельный вариант нужен потому, что паника не даёт значения SinkError;
    /// вызывающая сторона обязана обработать её так же, как отказ доставки.
    SinkPanic {
        /// Фактически доставленные реальные пакеты.
        delivery: SinkDelivery,
    },
}

/// Чистый обработчик захваченных пакетов.
pub struct Pipeline<Source, Sink, Time, Counters, Resolver, Policy> {
    config: PipelineConfig,
    source: Source,
    sink: Sink,
    clock: Time,
    metrics: Counters,
    resolver: Resolver,
    controller: Policy,
    flows: FlowTable,
    direct_flows: HashMap<FlowKey, DirectFlow>,
    pending_handshakes: HashMap<FlowKey, Duration>,
    paused: bool,
    shutdown: bool,
}

/// Sticky-direct решение потока до истечения TTL.
#[derive(Clone, Copy, Debug)]
struct DirectFlow {
    /// Момент, до которого поток остаётся direct.
    until: Duration,
    /// Наблюдённый origin (ISN+1); новый SYN с другим origin сбрасывает запись.
    origin: Option<u32>,
}

impl<Source, Sink, Time, Counters, Resolver>
    Pipeline<Source, Sink, Time, Counters, Resolver, DirectController>
where
    Source: PacketSource,
    Sink: PacketSink,
    Time: Clock,
    Counters: Metrics,
    Resolver: DomainResolver,
{
    /// Создаёт pipeline с безопасным Direct controller.
    pub fn new(
        config: PipelineConfig,
        source: Source,
        sink: Sink,
        clock: Time,
        metrics: Counters,
        resolver: Resolver,
    ) -> Pipeline<Source, Sink, Time, Counters, Resolver, DirectController> {
        let flows = FlowTable::new(FlowTableConfig::new(config.flow_capacity, config.flow_ttl));
        Pipeline {
            config,
            source,
            sink,
            clock,
            metrics,
            resolver,
            controller: DirectController,
            flows,
            direct_flows: HashMap::new(),
            pending_handshakes: HashMap::new(),
            paused: false,
            shutdown: false,
        }
    }
}

impl<Source, Sink, Time, Counters, Resolver, Policy>
    Pipeline<Source, Sink, Time, Counters, Resolver, Policy>
where
    Source: PacketSource,
    Sink: PacketSink,
    Time: Clock,
    Counters: Metrics,
    Resolver: DomainResolver,
    Policy: Controller,
{
    /// Заменяет controller политики выбора стратегии.
    pub fn with_controller<NewPolicy: Controller>(
        self,
        controller: NewPolicy,
    ) -> Pipeline<Source, Sink, Time, Counters, Resolver, NewPolicy> {
        Pipeline {
            config: self.config,
            source: self.source,
            sink: self.sink,
            clock: self.clock,
            metrics: self.metrics,
            resolver: self.resolver,
            controller,
            flows: self.flows,
            direct_flows: self.direct_flows,
            pending_handshakes: self.pending_handshakes,
            paused: self.paused,
            shutdown: self.shutdown,
        }
    }

    /// Включает maintenance direct mode.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Выключает maintenance direct mode.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Останавливает чтение источника.
    pub fn shutdown(&mut self) {
        self.shutdown = true;
        self.release_all_pins();
    }

    /// Возвращает sink для проверки отправленных пакетов.
    #[must_use]
    pub const fn sink(&self) -> &Sink {
        &self.sink
    }

    /// Возвращает controller для диагностики.
    #[must_use]
    pub const fn controller(&self) -> &Policy {
        &self.controller
    }

    /// Возвращает controller для обновления кандидатов и диагностики.
    #[must_use]
    pub fn controller_mut(&mut self) -> &mut Policy {
        &mut self.controller
    }

    /// Удаляет pins handshake-потоков, неактивных дольше flow TTL.
    pub fn prune_pending_handshakes(&mut self) {
        let Some(now) = self.clock_now() else {
            return;
        };
        let expired: Vec<FlowKey> = self
            .pending_handshakes
            .iter()
            .filter(|(_, last_seen)| now.saturating_sub(**last_seen) >= self.config.flow_ttl)
            .map(|(flow, _)| *flow)
            .collect();
        for flow in expired {
            self.complete_flow(&flow);
            self.pending_handshakes.remove(&flow);
        }
    }

    fn complete_flow(&mut self, flow: &FlowKey) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.controller.complete_flow(flow)));
    }

    /// Возвращает monotonic time, не разворачивая pipeline при панике clock.
    fn clock_now(&self) -> Option<Duration> {
        match catch_unwind(AssertUnwindSafe(|| self.clock.now())) {
            Ok(now) => Some(now),
            Err(_) => {
                self.increment(METRIC_CLOCK_ERRORS, 1);
                None
            }
        }
    }

    /// Возвращает wall clock для аудита и проверки свежести resolver.
    ///
    /// Паника clock означает, что время неизвестно, поэтому возвращается None,
    /// а не 0: ноль — валидный epoch timestamp и «самая старая» запись, и
    /// подставлять его вместо неизвестного времени нельзя.
    fn clock_wall_ms(&self) -> Option<u64> {
        match catch_unwind(AssertUnwindSafe(|| self.clock.wall_clock_ms())) {
            Ok(now) => Some(now),
            Err(_) => {
                self.increment(METRIC_CLOCK_ERRORS, 1);
                None
            }
        }
    }

    fn release_all_pins(&mut self) {
        let flows: Vec<FlowKey> = self.pending_handshakes.keys().copied().collect();
        for flow in flows {
            self.complete_flow(&flow);
        }
        self.pending_handshakes.clear();
    }

    /// Завершает handshake потока и снимает pin.
    pub fn complete_handshake(&mut self, flow: &FlowKey) {
        self.complete_flow(flow);
        self.pending_handshakes.remove(flow);
    }

    /// Передаёт успешный исход handshake адаптивной политике.
    pub fn record_success(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
    ) {
        if let Some(now) = self.clock_now() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.controller
                    .record_success(flow, domain, strategy, latency, now)
            }));
        }
        self.complete_handshake(flow);
    }

    /// Передаёт неуспешный исход handshake адаптивной политике.
    pub fn record_failure(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
    ) {
        if let Some(now) = self.clock_now() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.controller
                    .record_failure(flow, domain, strategy, latency, now)
            }));
        }
        self.complete_handshake(flow);
    }

    /// Обрабатывает следующий захваченный пакет.
    pub fn run_next(&mut self) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        if self.shutdown {
            return Ok(PipelineStep::Shutdown);
        }

        let packet = match self.source.recv() {
            Ok(Some(packet)) => packet,
            Ok(None) => {
                self.shutdown = true;
                self.release_all_pins();
                return Ok(PipelineStep::Shutdown);
            }
            Err(error) => {
                self.increment(METRIC_SOURCE_ERRORS, 1);
                return Err(PipelineError::Source(error));
            }
        };
        self.increment(METRIC_PACKETS, 1);
        self.process(packet)
    }

    fn process(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        let Some(started) = self.clock_now() else {
            // Время неизвестно: классификация и бюджет недостоверны, пакет
            // уходит direct. Паника clock не должна разворачивать run_next.
            return self.forward(packet);
        };
        let view = match PacketView::parse(&packet.bytes, &packet.addr) {
            Ok(view) => view,
            Err(_) => {
                self.increment(METRIC_PARSE_ERRORS, 1);
                return self.forward(packet);
            }
        };

        if self.paused
            || packet.addr.direction != PacketDirection::Outbound
            || packet.addr.impostor
            || packet.addr.loopback
            || !view.is_tcp()
            || !matches!(
                view.tcp().map(|tcp| tcp.header.dst_port),
                Some(HTTP_PORT | TLS_PORT)
            )
        {
            return self.forward(packet);
        }

        let key = view.flow_key();
        let tcp = match view.tcp() {
            Some(tcp) => tcp,
            None => return self.forward(packet),
        };
        if tcp.header.is_syn() {
            self.reset_reused_flow(&key, tcp.header.seq.wrapping_add(1), started);
        }

        if let Some(sticky) = self.direct_flows.get(&key).copied() {
            if sticky.until > started {
                self.increment(METRIC_STICKY_DIRECT, 1);
                return self.forward(packet);
            }
            self.direct_flows.remove(&key);
        }

        let payload = tcp.payload;
        if let Entry::Occupied(mut entry) = self.pending_handshakes.entry(key) {
            entry.insert(started);
            let _ = self.flows.get_or_create(key, started);
            return self.forward(packet);
        }
        let seq = if tcp.header.is_syn() {
            tcp.header.seq.wrapping_add(1)
        } else {
            tcp.header.seq
        };
        let mut update = match self.flows.get_or_create(key, started) {
            Some(entry) => {
                if tcp.header.is_syn() {
                    entry.observe_syn(tcp.header.seq);
                }
                entry.observe_segment(seq, payload)
            }
            None => {
                self.increment(METRIC_FLOW_OVERFLOW, 1);
                return self.forward(packet);
            }
        };

        let tracked = self.flows.lookup(&key, started);
        let mut domain = tracked.and_then(|entry| entry.domain()).cloned();
        // Resolver — резервный источник, SNI и Host всегда важнее. Поэтому он
        // применяется только к первому сегменту данных потока (seq == origin) и
        // только пока пересборка handshake не начата. Средний сегмент
        // ClientHello сам по себе Unclassified, и без этих условий кэш
        // закрепил бы за потоком чужой домен навсегда.
        let resolver_eligible = tracked.is_some_and(|entry| {
            entry
                .origin()
                .is_some_and(|origin| seq.wrapping_sub(origin) == 0)
                && !entry.has_pending_handshake()
        });
        // IP-литерал в Host или SNI — законченный ответ без домена: resolver
        // fallback не должен подменить его кэшем по IP назначения.
        let segment = segment_outcome(key.dst_port, payload);
        let incomplete = matches!(segment, SegmentOutcome::Incomplete);
        let non_domain = matches!(segment, SegmentOutcome::NonDomain);
        if domain.is_none()
            && resolver_eligible
            && !payload.is_empty()
            && !incomplete
            && !non_domain
        {
            // Без wall clock свежесть записи неизвестна: fallback пропускается,
            // пакет уходит direct. 0 вместо времени означал бы «очень старая
            // запись» и мог бы привести к чужому домену.
            if let Some(now_ms) = self.clock_wall_ms() {
                let cached = classify_by_ip_at(&self.resolver, IpAddr::V4(view.ipv4().dst), now_ms);
                if cached.is_known() {
                    domain = cached.domain().cloned();
                    update = self.flows.update(key, started, cached);
                }
            }
        }

        let Some(domain) = domain else {
            return self.forward(packet);
        };
        if update != FlowUpdate::Classified {
            return self.forward(packet);
        }

        // Домен получен пересборкой нескольких сегментов: текущий сегмент не
        // содержит полного handshake, поэтому известные стратегии применить
        // нельзя. Причина фиксируется отдельно от transform_fail_open.
        if self
            .flows
            .lookup(&key, started)
            .and_then(FlowEntry::classification)
            .is_some_and(|classification| classification.evidence.is_reassembled())
        {
            return self.reassembled_direct(&key, &domain, packet);
        }

        let origin = self.flows.lookup(&key, started).and_then(FlowEntry::origin);
        let Some(now) = self.clock_now() else {
            self.flows.remove(&key);
            self.mark_direct(key, origin, started);
            return self.forward(packet);
        };
        let elapsed = now.saturating_sub(started);
        if self.config.handshake_budget.is_zero() || elapsed > self.config.handshake_budget {
            self.increment(METRIC_TIME_BUDGET_EXCEEDED, 1);
            self.flows.remove(&key);
            self.mark_direct(key, origin, started);
            return self.forward(packet);
        }

        let handshake_capacity = self
            .config
            .handshake_capacity
            .min(self.config.flow_capacity);
        if self.pending_handshakes.len() >= handshake_capacity {
            self.prune_pending_handshakes();
        }
        if self.pending_handshakes.len() >= handshake_capacity {
            self.increment(METRIC_HANDSHAKE_OVERFLOW, 1);
            self.mark_direct(key, origin, started);
            return self.forward(packet);
        }

        let decision = catch_unwind(AssertUnwindSafe(|| {
            self.controller.decide_at(&key, Some(&domain), started)
        }))
        .unwrap_or(Decision::Direct);
        let is_probe = matches!(decision, Decision::Probe(_));
        let strategy_id = match decision {
            Decision::Direct | Decision::Quarantine(_) => return self.forward(packet),
            Decision::Apply(id) | Decision::Probe(id) => id,
        };
        let Some(strategy) = self.config.strategy(&strategy_id) else {
            self.increment(METRIC_UNKNOWN_STRATEGY, 1);
            self.complete_flow(&key);
            return self.forward(packet);
        };

        let plan = match catch_unwind(AssertUnwindSafe(|| strategy.apply(&view))) {
            Ok(plan) => plan,
            Err(_) => {
                self.complete_flow(&key);
                return self.forward(packet);
            }
        };
        if plan.is_fail_open() {
            self.complete_flow(&key);
            self.pending_handshakes.remove(&key);
            let result = self.forward(plan.original);
            let reason = match &result {
                Ok(PipelineStep::Forwarded(_)) => REASON_TRANSFORM_FAIL_OPEN,
                _ => REASON_TRANSFORM_SINK_ERROR,
            };
            self.count_fail_open(reason);
            self.record_decision(&key, &domain, Some(&strategy_id), reason);
            return result;
        }
        self.pending_handshakes.insert(key, started);
        let result = self.inject(plan);
        let reason = match &result {
            Ok(PipelineStep::Injected(_)) => {
                if is_probe {
                    REASON_STRATEGY_PROBE
                } else {
                    REASON_STRATEGY_APPLIED
                }
            }
            Ok(PipelineStep::Forwarded(_)) => REASON_TRANSFORM_FAIL_OPEN,
            // inject не возвращает Shutdown; ветка закрывает exhaustiveness.
            Ok(PipelineStep::Shutdown) => REASON_TRANSFORM_SHUTDOWN,
            Err(_) => REASON_TRANSFORM_SINK_ERROR,
        };
        self.count_fail_open(reason);
        self.record_decision(&key, &domain, Some(&strategy_id), reason);
        if !matches!(&result, Ok(PipelineStep::Injected(_))) {
            self.complete_flow(&key);
            self.pending_handshakes.remove(&key);
        }
        result
    }

    /// Сбрасывает состояние живого пятикортежа при новом SYN с другим ISN.
    ///
    /// Ретрансмиссия SYN с тем же ISN ничего не сбрасывает: origin, sticky и
    /// pin остаются, поэтому дубликат не создаёт вторую мутацию.
    fn reset_reused_flow(&mut self, key: &FlowKey, origin: u32, now: Duration) {
        let flow_reused = self
            .flows
            .lookup(key, now)
            .and_then(FlowEntry::origin)
            .is_some_and(|live| live != origin);
        let sticky_reused = self
            .direct_flows
            .get(key)
            .is_some_and(|sticky| sticky.origin != Some(origin));
        if !flow_reused && !sticky_reused {
            return;
        }

        self.complete_flow(key);
        self.pending_handshakes.remove(key);
        self.flows.remove(key);
        self.direct_flows.remove(key);
        self.increment(METRIC_FLOW_REUSE, 1);
    }

    /// Отправляет direct пакет, домен которого получен пересборкой.
    fn reassembled_direct(
        &mut self,
        key: &FlowKey,
        domain: &DomainName,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment(METRIC_FAIL_OPEN, 1);
        self.increment(METRIC_FAIL_OPEN_REASSEMBLED, 1);
        self.complete_flow(key);
        self.pending_handshakes.remove(key);
        let result = self.forward(packet);
        self.record_decision(key, domain, None, REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED);
        result
    }

    /// Считает fail-open только для причин, которые действительно им являются.
    fn count_fail_open(&self, reason: &str) {
        match reason {
            REASON_TRANSFORM_FAIL_OPEN => {
                self.increment(METRIC_FAIL_OPEN, 1);
                self.increment(METRIC_FAIL_OPEN_TRANSFORM, 1);
            }
            REASON_TRANSFORM_SINK_ERROR => {
                self.increment(METRIC_FAIL_OPEN, 1);
                self.increment(METRIC_FAIL_OPEN_SINK, 1);
            }
            _ => {}
        }
    }

    fn increment(&self, metric: &str, delta: u64) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.metrics.increment(metric, delta)));
    }

    fn mark_direct(&mut self, key: FlowKey, origin: Option<u32>, now: Duration) {
        if self.config.flow_capacity > 0
            && !self.direct_flows.contains_key(&key)
            && self.direct_flows.len() >= self.config.flow_capacity
        {
            if let Some((oldest, _)) = self
                .direct_flows
                .iter()
                .min_by_key(|(_, sticky)| sticky.until)
            {
                let oldest = *oldest;
                self.direct_flows.remove(&oldest);
            }
        }
        self.direct_flows.insert(
            key,
            DirectFlow {
                until: now.saturating_add(self.config.flow_ttl),
                origin,
            },
        );
    }

    /// Отправляет пакет в sink, превращая панику в ошибку доставки.
    fn deliver(&mut self, packet: &PacketRecord) -> Result<(), DeliveryError<Sink::Error>> {
        match catch_unwind(AssertUnwindSafe(|| self.sink.send(packet))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DeliveryError::Failed(error)),
            Err(_) => {
                self.increment(METRIC_SINK_PANICS, 1);
                Err(DeliveryError::Panicked)
            }
        }
    }

    /// Отправляет оригинал после отказа преобразования.
    fn forward_after_failure(
        &mut self,
        original: PacketRecord,
        delivery: SinkDelivery,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        match self.deliver(&original) {
            Ok(()) => {
                self.increment(METRIC_DIRECT, 1);
                Ok(PipelineStep::Forwarded(original))
            }
            Err(DeliveryError::Failed(error)) => Err(PipelineError::Sink { error, delivery }),
            Err(DeliveryError::Panicked) => Err(PipelineError::SinkPanic { delivery }),
        }
    }

    fn forward(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment(METRIC_DIRECT, 1);
        match self.deliver(&packet) {
            Ok(()) => Ok(PipelineStep::Forwarded(packet)),
            Err(DeliveryError::Failed(_)) => {
                self.increment(METRIC_SINK_ERRORS, 1);
                match self.deliver(&packet) {
                    Ok(()) => Ok(PipelineStep::Forwarded(packet)),
                    Err(DeliveryError::Failed(error)) => Err(PipelineError::Sink {
                        error,
                        delivery: SinkDelivery::None,
                    }),
                    Err(DeliveryError::Panicked) => Err(PipelineError::SinkPanic {
                        delivery: SinkDelivery::None,
                    }),
                }
            }
            Err(DeliveryError::Panicked) => Err(PipelineError::SinkPanic {
                delivery: SinkDelivery::None,
            }),
        }
    }

    fn inject(
        &mut self,
        plan: TransformPlan,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        if plan.outputs.is_empty() {
            return self.forward(plan.original);
        }

        for output in &plan.fake_packets {
            let packet = packet_from_output(output);
            match self.deliver(&packet) {
                Ok(()) => {}
                Err(DeliveryError::Failed(_)) => {
                    self.increment(METRIC_SINK_ERRORS, 1);
                    return self.forward_after_failure(plan.original, SinkDelivery::None);
                }
                Err(DeliveryError::Panicked) => {
                    return self.forward_after_failure(plan.original, SinkDelivery::None);
                }
            }
        }

        for (index, output) in plan.outputs.iter().enumerate() {
            let packet = packet_from_output(output);
            match self.deliver(&packet) {
                Ok(()) => {}
                Err(DeliveryError::Failed(error)) => {
                    self.increment(METRIC_SINK_ERRORS, 1);
                    if index == 0 {
                        return self.forward_after_failure(plan.original, SinkDelivery::None);
                    }
                    return Err(PipelineError::Sink {
                        error,
                        delivery: SinkDelivery::Partial(index),
                    });
                }
                Err(DeliveryError::Panicked) => {
                    if index == 0 {
                        return self.forward_after_failure(plan.original, SinkDelivery::None);
                    }
                    return Err(PipelineError::SinkPanic {
                        delivery: SinkDelivery::Partial(index),
                    });
                }
            }
        }

        self.increment(METRIC_INJECTED, 1);
        Ok(PipelineStep::Injected(plan))
    }

    fn record_decision(
        &self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: Option<&StrategyId>,
        reason: &str,
    ) {
        // Паника wall clock уже учтена в pipeline.clock_errors через общий
        // helper. 0 здесь — явная метка неизвестного времени, а не «сейчас».
        let timestamp_ms = self.clock_wall_ms().unwrap_or_default();
        let mut event = AuditEvent::new(timestamp_ms, AuditCategory::Decision)
            .with_flow(*flow)
            .with_domain(domain.clone())
            .with_reason(reason);
        if let Some(strategy) = strategy {
            event = event.with_strategy(strategy.clone());
        }
        let _ = catch_unwind(AssertUnwindSafe(|| self.controller.observe(&event)));
    }
}

fn packet_from_output(output: &OutPacket) -> PacketRecord {
    let mut address: PacketAddr = output.address;
    address.impostor = output.impostor;
    PacketRecord::new(output.bytes.clone(), address)
}

/// Безопасная политика по умолчанию: весь трафик идёт direct.
pub struct DirectController;

impl Controller for DirectController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {}
}
