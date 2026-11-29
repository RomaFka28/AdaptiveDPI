//! Порты чистого ядра, которые реализуют адаптеры, fake'и и тесты.
//!
//! Все traits object-safe и используют только типы adpi-model и std. WinDivert,
//! Tokio и Windows handles не упоминаются, поэтому ядро проверяется
//! детерминированными fake'ами.

use std::net::IpAddr;
use std::time::Duration;

use adpi_model::{AuditEvent, ConfigVersion, Decision, DomainName, FlowKey, PacketRecord};

/// Источник захваченных пакетов.
///
/// Ok(None) означает штатное завершение источника; ошибка означает сбой
/// захвата, и вызывающий код обязан сохранить fail-open.
pub trait PacketSource {
    /// Ошибка конкретного адаптера захвата.
    type Error;

    /// Ждёт один пакет или завершения источника.
    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error>;
}

/// Приёмник для reinject и синтетических пакетов.
pub trait PacketSink {
    /// Ошибка конкретного адаптера отправки.
    type Error;

    /// Отправляет один пакет.
    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error>;
}

/// Источник времени с раздельными monotonic и wall-clock представлениями.
///
/// Monotonic time отсчитывается от произвольного начала и единственный подходит
/// для timeout, latency и quarantine. Wall-clock возвращает миллисекунды Unix
/// epoch для аудита; он может прыгать при коррекции системных часов и не должен
/// управлять интервалами. Тесты подают вручную продвигаемые часы без sleep.
pub trait Clock {
    /// Возвращает текущее monotonic time.
    fn now(&self) -> Duration;

    /// Возвращает миллисекунды Unix epoch для аудита.
    fn wall_clock_ms(&self) -> u64;
}

/// Приёмник счётчиков и наблюдений задержки.
pub trait Metrics {
    /// Добавляет delta к именованному счётчику.
    fn increment(&self, metric: &str, delta: u64);

    /// Записывает одно наблюдение длительности для именованной метрики.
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

/// Отображает удалённый IP в ранее наблюдённый домен.
pub trait DomainResolver {
    /// Возвращает канонический домен для IP, если он известен.
    fn by_ip(&self, ip: IpAddr) -> Option<DomainName>;

    /// Returns a domain using the observation time and cache TTL.
    ///
    /// Expiring adapters override this method. The default preserves compatibility
    /// with resolvers whose entries do not become stale.
    fn by_ip_at(&self, ip: IpAddr, _now_ms: u64) -> Option<DomainName> {
        self.by_ip(ip)
    }
}

/// Read-side доступ к активной конфигурации.
///
/// Первой фазе нужна только версия для логов и аудита; валидированный apply
/// добавляет конфигурационный крейт после появления схемы.
pub trait ConfigStore {
    /// Возвращает версию активной конфигурации.
    fn current_version(&self) -> ConfigVersion;
}

/// Политика превращает поток и его домен в решение.
pub trait Controller {
    /// Совместимый вход без явного времени.
    ///
    /// Не авторитетен для адаптивных политик: production pipeline вызывает
    /// decide_at. Default implementation сохраняет поведение старых controller'ов.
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

    /// Принимает audit event, возникший при обработке потока.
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
