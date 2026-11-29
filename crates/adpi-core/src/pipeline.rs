//! Сквозной pure pipeline: capture → classify → policy → transform → sink.
//!
//! Любая ошибка классификации, политики или преобразования оставляет исходный
//! пакет без изменений. Pipeline не знает о Windows, драйвере, сети и времени
//! ожидания: все порты приходят из traits, поэтому тесты полностью детерминированы.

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

use crate::classify::{classify_by_ip, segment_outcome, SegmentOutcome, HTTP_PORT, TLS_PORT};
pub use crate::decision::{PipelineConfig, PipelineStep};
use crate::flow_table::{FlowTable, FlowTableConfig, FlowUpdate};
use crate::traits::{Clock, Controller, DomainResolver, Metrics, PacketSink, PacketSource};

/// Степень доставки перед ошибкой sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkDelivery {
    /// Не доставлен ни original, ни реальный output.
    None,
    /// Доставлено указанное число реальных outputs до ошибки.
    Partial(usize),
    /// Все реальные outputs доставлены; ошибка относится к пост-обработке.
    OutputsDelivered,
}

/// Ошибка capture/sink или превышения классификационного бюджета.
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
    /// Классификация не уложилась в бюджет; пакет отправлен direct.
    Timeout,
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
    direct_flows: HashMap<FlowKey, Duration>,
    pending_handshakes: HashMap<FlowKey, Duration>,
    paused: bool,
    shutdown: bool,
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
        let now = self.clock.now();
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
        let now = self.clock.now();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller
                .record_success(flow, domain, strategy, latency, now)
        }));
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
        let now = self.clock.now();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.controller
                .record_failure(flow, domain, strategy, latency, now)
        }));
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
                self.increment("pipeline.source_errors", 1);
                return Err(PipelineError::Source(error));
            }
        };
        self.increment("pipeline.packets", 1);
        self.process(packet)
    }

    fn process(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        let started = self.clock.now();
        let view = match PacketView::parse(&packet.bytes, &packet.addr) {
            Ok(view) => view,
            Err(_) => {
                self.increment("pipeline.parse_errors", 1);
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
        if self
            .direct_flows
            .get(&key)
            .copied()
            .is_some_and(|until| until > started)
        {
            self.increment("pipeline.sticky_direct", 1);
            return self.forward(packet);
        }
        if self.direct_flows.contains_key(&key) {
            self.direct_flows.remove(&key);
        }

        let tcp = match view.tcp() {
            Some(tcp) => tcp,
            None => return self.forward(packet),
        };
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
                self.increment("pipeline.flow_overflow", 1);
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
        let incomplete = matches!(
            segment_outcome(key.dst_port, payload),
            SegmentOutcome::Incomplete
        );
        if domain.is_none() && resolver_eligible && !payload.is_empty() && !incomplete {
            let cached = classify_by_ip(&self.resolver, IpAddr::V4(view.ipv4().dst));
            if cached.is_known() {
                domain = cached.domain().cloned();
                update = self.flows.update(key, started, cached);
            }
        }

        let Some(domain) = domain else {
            return self.forward(packet);
        };
        if update != FlowUpdate::Classified {
            return self.forward(packet);
        }

        let elapsed = self.clock.now().saturating_sub(started);
        if self.config.handshake_budget.is_zero() || elapsed > self.config.handshake_budget {
            self.increment("pipeline.time_budget_exceeded", 1);
            self.flows.remove(&key);
            self.mark_direct(key, started);
            return self.forward(packet);
        }

        if self.pending_handshakes.len() >= self.config.flow_capacity {
            self.prune_pending_handshakes();
        }
        if self.pending_handshakes.len() >= self.config.flow_capacity {
            self.increment("pipeline.handshake_overflow", 1);
            self.mark_direct(key, started);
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
            self.increment("pipeline.unknown_strategy", 1);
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
            let result = self.forward(plan.original);
            self.record_decision(&key, &domain, &strategy_id, "transform_fail_open");
            return result;
        }
        self.pending_handshakes.insert(key, started);
        let result = self.inject(plan);
        let reason = match &result {
            Ok(PipelineStep::Injected(_)) => {
                if is_probe {
                    "strategy_probe"
                } else {
                    "strategy_applied"
                }
            }
            Ok(PipelineStep::Forwarded(_)) => "transform_fail_open",
            Err(_) => "transform_sink_error",
            Ok(PipelineStep::Shutdown) => "transform_shutdown",
        };
        self.record_decision(&key, &domain, &strategy_id, reason);
        if !matches!(&result, Ok(PipelineStep::Injected(_))) {
            self.complete_flow(&key);
            self.pending_handshakes.remove(&key);
        }
        result
    }

    fn increment(&self, metric: &str, delta: u64) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.metrics.increment(metric, delta)));
    }

    fn mark_direct(&mut self, key: FlowKey, now: Duration) {
        if self.config.flow_capacity > 0
            && !self.direct_flows.contains_key(&key)
            && self.direct_flows.len() >= self.config.flow_capacity
        {
            if let Some((oldest, _)) = self.direct_flows.iter().min_by_key(|(_, until)| **until) {
                let oldest = *oldest;
                self.direct_flows.remove(&oldest);
            }
        }
        self.direct_flows
            .insert(key, now.saturating_add(self.config.flow_ttl));
    }

    fn forward(
        &mut self,
        packet: PacketRecord,
    ) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        self.increment("pipeline.direct", 1);
        if let Err(_error) = self.sink.send(&packet) {
            self.increment("pipeline.sink_errors", 1);
            if let Err(fallback) = self.sink.send(&packet) {
                return Err(PipelineError::Sink {
                    error: fallback,
                    delivery: SinkDelivery::None,
                });
            }
        }
        Ok(PipelineStep::Forwarded(packet))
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
            if let Err(_error) = self.sink.send(&packet) {
                self.increment("pipeline.sink_errors", 1);
                if let Err(fallback) = self.sink.send(&plan.original) {
                    return Err(PipelineError::Sink {
                        error: fallback,
                        delivery: SinkDelivery::None,
                    });
                }
                self.increment("pipeline.direct", 1);
                return Ok(PipelineStep::Forwarded(plan.original));
            }
        }

        for (index, output) in plan.outputs.iter().enumerate() {
            let packet = packet_from_output(output);
            if let Err(error) = self.sink.send(&packet) {
                self.increment("pipeline.sink_errors", 1);
                if index == 0 {
                    if let Err(fallback) = self.sink.send(&plan.original) {
                        return Err(PipelineError::Sink {
                            error: fallback,
                            delivery: SinkDelivery::None,
                        });
                    }
                    self.increment("pipeline.direct", 1);
                    return Ok(PipelineStep::Forwarded(plan.original));
                }
                return Err(PipelineError::Sink {
                    error,
                    delivery: SinkDelivery::Partial(index),
                });
            }
        }

        self.increment("pipeline.injected", 1);
        Ok(PipelineStep::Injected(plan))
    }

    fn record_decision(
        &self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        reason: &str,
    ) {
        let event = AuditEvent::new(self.clock.wall_clock_ms(), AuditCategory::Decision)
            .with_flow(*flow)
            .with_domain(domain.clone())
            .with_strategy(strategy.clone())
            .with_reason(reason);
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
