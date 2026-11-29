//! Ports used by the pure core and implemented by adapters, fakes and tests.
//!
//! Every trait is object-safe and uses only types from adpi-model and the
//! standard library. No trait mentions WinDivert, Tokio or Windows handles, so
//! the core can be exercised with deterministic fakes.

use std::net::IpAddr;
use std::time::Duration;

use adpi_model::{AuditEvent, ConfigVersion, Decision, DomainName, FlowKey, PacketRecord};

/// Source of captured packets.
///
/// Returning Ok(None) means the source shut down cleanly; an error means
/// capture failed and the caller must fail open.
pub trait PacketSource {
    /// Error returned by the concrete capture adapter.
    type Error;

    /// Blocks until one packet is available or the source shuts down.
    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error>;
}

/// Destination for reinjected or synthetic packets.
pub trait PacketSink {
    /// Error returned by the concrete injection adapter.
    type Error;

    /// Sends one packet.
    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error>;
}

/// Time source with separate monotonic and wall-clock views.
///
/// The monotonic view is a duration since an arbitrary origin and is the only
/// one suitable for timeouts, latency measurements and quarantine deadlines.
/// The wall-clock view supplies Unix epoch milliseconds for audit records; it
/// may jump when the system clock is adjusted and must not drive intervals.
/// Tests supply a manually advanced clock instead of sleeping.
pub trait Clock {
    /// Returns the current monotonic time.
    fn now(&self) -> Duration;

    /// Returns milliseconds since the Unix epoch for audit timestamps.
    fn wall_clock_ms(&self) -> u64;
}

/// Sink for counters and latency observations.
pub trait Metrics {
    /// Adds delta to a named counter.
    fn increment(&self, metric: &str, delta: u64);

    /// Records one duration observation for a named metric.
    fn observe(&self, metric: &str, value: Duration);
}

/// Debug-форма порта `Metrics` для структур, которые держат его в поле.
///
/// Rust не разрешает `dyn Metrics + Debug`: второй не-auto trait в trait object
/// запрещён (E0225). Этот supertrait сохраняет ровно то, что нужно селектору:
/// `Selector` остаётся `Debug`, а порт остаётся без `Send`/`Sync`, поэтому
/// существующий Rc-based `FakeMetrics` продолжает работать.
pub trait MetricsDebug: Metrics + std::fmt::Debug {}

impl<T: Metrics + std::fmt::Debug + ?Sized> MetricsDebug for T {}

/// Maps a remote IP address to the domain observed for it.
pub trait DomainResolver {
    /// Returns the canonical domain associated with the IP, if known.
    fn by_ip(&self, ip: IpAddr) -> Option<DomainName>;

    /// Returns a domain using the observation time and cache TTL.
    ///
    /// Expiring adapters override this method. The default preserves compatibility
    /// with resolvers whose entries do not become stale.
    fn by_ip_at(&self, ip: IpAddr, _now_ms: u64) -> Option<DomainName> {
        self.by_ip(ip)
    }
}

/// Read-side access to the active configuration.
///
/// Phase 1 needs only the version for logging and audit; validated apply is
/// added by the configuration crate once the schema exists.
pub trait ConfigStore {
    /// Returns the version of the currently active configuration.
    fn current_version(&self) -> ConfigVersion;
}

/// Policy entry point that turns a flow and its domain into a decision.
pub trait Controller {
    /// Decides how a packet for the flow should be handled.
    ///
    /// The domain is None when classification produced no SNI or Host.
    fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision;

    /// Принимает решение с явным monotonic timestamp.
    ///
    /// Адаптивные политики переопределяют метод; старые controller'ы сохраняют
    /// прежнее поведение через default implementation.
    fn decide_at(
        &mut self,
        flow: &FlowKey,
        domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        let _ = now;
        self.decide(flow, domain)
    }

    /// Records an audit event produced while handling a flow.
    fn observe(&self, event: &AuditEvent);

    /// Завершает pin потока после handshake.
    fn complete_flow(&mut self, _flow: &FlowKey) {}

    /// Учитывает успешный handshake.
    fn record_success(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &adpi_model::StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
    }

    /// Учитывает неуспешный handshake.
    fn record_failure(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &adpi_model::StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
    }
}
