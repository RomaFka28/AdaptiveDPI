//! Сквозной pure pipeline: capture → classify → policy → transform → sink.
//!
//! Любая ошибка классификации, политики или преобразования оставляет исходный
//! пакет без изменений. Pipeline не знает о Windows, драйвере, сети и времени
//! ожидания: все порты приходят из traits, поэтому тесты полностью детерминированы.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::IpAddr;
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

/// Ошибка capture/sink или превышение времени обработки.
#[derive(Debug)]
pub enum PipelineError<SourceError, SinkError> {
    /// Источник не смог доставить пакет; захваченного пакета нет.
    Source(SourceError),
    /// Sink не принял пакет даже после fail-open попытки.
    Sink(SinkError),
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
            self.controller.complete_flow(&flow);
            self.pending_handshakes.remove(&flow);
        }
    }

    fn release_all_pins(&mut self) {
        for flow in self.pending_handshakes.keys() {
            self.controller.complete_flow(flow);
        }
        self.pending_handshakes.clear();
    }

    /// Завершает handshake потока и снимает pin.
    pub fn complete_handshake(&mut self, flow: &FlowKey) {
        self.controller.complete_flow(flow);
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
        self.controller
            .record_success(flow, domain, strategy, latency, now);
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
        self.controller
            .record_failure(flow, domain, strategy, latency, now);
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
                self.metrics.increment("pipeline.source_errors", 1);
                return Err(PipelineError::Source(error));
            }
        };
        self.metrics.increment("pipeline.packets", 1);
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
                self.metrics.increment("pipeline.parse_errors", 1);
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
            self.metrics.increment("pipeline.sticky_direct", 1);
            return self.forward(packet);
        }
        if self.direct_flows.contains_key(&key) {
            self.direct_flows.remove(&key);
        }

        let (seq, payload) = match view.tcp() {
            Some(tcp) => (tcp.header.seq, tcp.payload),
            None => return self.forward(packet),
        };
        if let Entry::Occupied(mut entry) = self.pending_handshakes.entry(key) {
            entry.insert(started);
            let _ = self.flows.get_or_create(key, started);
            return self.forward(packet);
        }
        let mut update = match self.flows.get_or_create(key, started) {
            Some(entry) => entry.observe_segment(seq, payload),
            None => {
                self.metrics.increment("pipeline.flow_overflow", 1);
                return self.forward(packet);
            }
        };

        let mut domain = self
            .flows
            .lookup(&key, started)
            .and_then(|entry| entry.domain())
            .cloned();
        let incomplete = matches!(
            segment_outcome(key.dst_port, payload),
            SegmentOutcome::Incomplete
        );
        if domain.is_none() && !payload.is_empty() && !incomplete {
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
            self.metrics.increment("pipeline.time_budget_exceeded", 1);
            self.flows.remove(&key);
            self.mark_direct(key, started);
            return self.forward(packet);
        }

        if self.pending_handshakes.len() >= self.config.flow_capacity {
            self.prune_pending_handshakes();
        }
        if self.pending_handshakes.len() >= self.config.flow_capacity {
            self.metrics.increment("pipeline.handshake_overflow", 1);
            self.mark_direct(key, started);
            return self.forward(packet);
        }

        let decision = self.controller.decide_at(&key, Some(&domain), started);
        let strategy_id = match decision {
            Decision::Direct | Decision::Quarantine(_) => return self.forward(packet),
            Decision::Apply(id) | Decision::Probe(id) => id,
        };
        let Some(strategy) = self.config.strategy(&strategy_id) else {
            self.metrics.increment("pipeline.unknown_strategy", 1);
            self.controller.complete_flow(&key);
            return self.forward(packet);
        };

        let plan = strategy.apply(&view);
        self.record_decision(&key, &domain, &strategy_id, "strategy_applied");
        self.pending_handshakes.insert(key, started);
        let result = self.inject(plan);
        if !matches!(&result, Ok(PipelineStep::Injected(_))) {
            self.controller.complete_flow(&key);
            self.pending_handshakes.remove(&key);
        }
        result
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
        self.metrics.increment("pipeline.direct", 1);
        if let Err(_error) = self.sink.send(&packet) {
            self.metrics.increment("pipeline.sink_errors", 1);
            if let Err(fallback) = self.sink.send(&packet) {
                return Err(PipelineError::Sink(fallback));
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

        for (index, output) in plan.outputs.iter().enumerate() {
            let packet = packet_from_output(output);
            if let Err(error) = self.sink.send(&packet) {
                self.metrics.increment("pipeline.sink_errors", 1);
                if index == 0 {
                    if let Err(fallback) = self.sink.send(&plan.original) {
                        return Err(PipelineError::Sink(fallback));
                    }
                    return Ok(PipelineStep::Forwarded(plan.original));
                }
                return Err(PipelineError::Sink(error));
            }
        }
        for output in &plan.fake_packets {
            let packet = packet_from_output(output);
            if let Err(error) = self.sink.send(&packet) {
                self.metrics.increment("pipeline.sink_errors", 1);
                return Err(PipelineError::Sink(error));
            }
        }

        self.metrics.increment("pipeline.injected", 1);
        Ok(PipelineStep::Injected(plan))
    }

    fn record_decision(
        &self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        reason: &str,
    ) {
        self.controller.observe(
            &AuditEvent::new(self.clock.wall_clock_ms(), AuditCategory::Decision)
                .with_flow(*flow)
                .with_domain(domain.clone())
                .with_strategy(strategy.clone())
                .with_reason(reason),
        );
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
