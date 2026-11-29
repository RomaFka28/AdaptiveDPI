//! Сквозной pure pipeline: capture → classify → policy → transform → sink.
//!
//! Любая ошибка классификации, политики или преобразования оставляет исходный
//! пакет без изменений. Pipeline не знает о Windows, драйвере, сети и времени
//! ожидания: все порты приходят из traits, поэтому тесты полностью детерминированы.

use std::net::IpAddr;

use adpi_model::{
    AuditCategory, AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketDirection,
    PacketRecord, StrategyId,
};
use adpi_packet::PacketView;
use adpi_strategies::{OutPacket, TransformPlan};

use crate::classify::{classify_by_ip, HTTP_PORT, TLS_PORT};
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
    }

    /// Возвращает sink для проверки отправленных пакетов.
    #[must_use]
    pub const fn sink(&self) -> &Sink {
        &self.sink
    }

    /// Обрабатывает следующий захваченный пакет.
    pub fn run_next(&mut self) -> Result<PipelineStep, PipelineError<Source::Error, Sink::Error>> {
        if self.shutdown {
            return Ok(PipelineStep::Shutdown);
        }

        let packet = match self.source.recv() {
            Ok(Some(packet)) => packet,
            Ok(None) => return Ok(PipelineStep::Shutdown),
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
        let (seq, payload) = match view.tcp() {
            Some(tcp) => (tcp.header.seq, tcp.payload),
            None => return self.forward(packet),
        };
        let update = match self.flows.get_or_create(key, started) {
            Some(entry) => entry.observe_segment(seq, payload),
            None => {
                self.metrics.increment("pipeline.flow_overflow", 1);
                return self.forward(packet);
            }
        };

        let domain = self
            .flows
            .lookup(&key, started)
            .and_then(|entry| entry.domain())
            .cloned()
            .or_else(
                || match classify_by_ip(&self.resolver, IpAddr::V4(view.ipv4().dst)) {
                    classification if classification.is_known() => classification.domain().cloned(),
                    _ => None,
                },
            );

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
            return self.forward(packet);
        }

        let decision = self.controller.decide(&key, Some(&domain));
        let strategy_id = match decision {
            Decision::Direct | Decision::Quarantine(_) => return self.forward(packet),
            Decision::Apply(id) | Decision::Probe(id) => id,
        };
        let Some(strategy) = self.config.strategy(&strategy_id) else {
            self.metrics.increment("pipeline.unknown_strategy", 1);
            return self.forward(packet);
        };

        let plan = strategy.apply(&view);
        self.record_decision(&key, &domain, &strategy_id, "strategy_applied");
        self.inject(plan)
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

        for output in &plan.outputs {
            let packet = packet_from_output(output);
            if let Err(_error) = self.sink.send(&packet) {
                self.metrics.increment("pipeline.sink_errors", 1);
                if let Err(fallback) = self.sink.send(&plan.original) {
                    return Err(PipelineError::Sink(fallback));
                }
                return Ok(PipelineStep::Forwarded(plan.original));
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
