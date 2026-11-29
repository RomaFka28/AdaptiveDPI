//! WinDivert-адаптер: источник, сток, ограниченная очередь и fail-open close.
//!
//! Один handle на процесс. `WindowsPacketSource` читает пакеты и `WindowsPacketSink`
//! возвращает их в сеть; оба смотрят в одно состояние через `Arc`.
//!
//! # Fail-open
//!
//! WinDivert удаляет перехваченный пакет из обычного пути, поэтому забыть про
//! пакет означает потерять трафик. Адаптер соблюдает четыре правила:
//!
//! * impostor, loopback и входящие пакеты не отдаются в pipeline, а сразу
//!   возвращаются в сеть;
//! * пакет, который не помещается в ограниченную очередь in-flight, тоже
//!   уходит direct;
//! * ошибка `send` возвращает исходный пакет (`send_with_fallback`) и не
//!   удаляет его из очереди до успешной отправки;
//! * `close` переинжектирует всё, что ещё не отправлено, и закрывает handle
//!   ровно один раз; повторный вызов безопасен.
//!
//! # Метрики
//!
//! `open` не публикует метрики. `open_with_metrics` — opt-in путь для
//! production-композиции: в общий sink уходит только `adapter.queue_drops`, и
//! только для настоящих потерь (пакет, возвращённый драйвером после close, и
//! неудачная переинжекция очереди при close). Пакет, вытесненный из очереди и
//! отправленный direct, не считается потерей.
//!
//! Мьютекс состояния **не** удерживается во время блокирующего
//! `WinDivertRecv`: `close` из другого потока сначала вызывает
//! `WinDivertShutdown(RECV)` без мьютекса, чтобы разбудить recv, затем ждёт
//! на condvar, пока recv вернётся из FFI и положит пакет в очередь, и только
//! после этого переинжектирует очередь и закрывает handle. Поэтому остановка
//! сервиса не зависает на простаивающей машине, а handle не закрывается под
//! выполняющимся `WinDivertRecv`.
//!
//! # Unsafe
//!
//! Все вызовы WinDivert идут через таблицу `WinDivertBinding`, поэтому тесты
//! подставляют mock и не загружают драйвер. Крейт не ссылается на символы
//! WinDivert: таблицу собирает загрузчик `WinDivert.dll` в сервисном слое.
//! Каждый `unsafe`-блок сопровождается SAFETY-комментарием.

use std::ffi::CString;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use adpi_config::ServiceConfig;
use adpi_core::metric_names::ADAPTER_QUEUE_DROP_METRIC;
use adpi_core::{Metrics, PacketSink, PacketSource};
use adpi_model::{PacketAddr, PacketDirection, PacketRecord};

use crate::addr;
use crate::binding::{
    self, Address, Handle, Param, WinDivertCloseFn, WinDivertGetParamFn, WinDivertOpenFn,
    WinDivertRecvFn, WinDivertSendFn, WinDivertSetParamFn, WinDivertShutdownFn,
};
use crate::checksum;
use crate::filter::build_filter;
use crate::watchdog::Watchdog;

/// Максимальная длина IPv4-пакета, принимаемая за один `recv`.
pub const RECV_BUFFER_LEN: usize = 65_535;

/// Приоритет handle: 0 — обычный порядок захвата WinDivert.
pub const OPEN_PRIORITY: i16 = 0;

/// Флаги открытия: обычный handle без sniff, drop и recv-only.
pub const OPEN_FLAGS: u64 = 0;

/// Поддерживаемая major-версия WinDivert.
pub const SUPPORTED_VERSION_MAJOR: u64 = 2;

/// Поддерживаемая minor-версия WinDivert.
pub const SUPPORTED_VERSION_MINOR: u64 = 2;

/// Время жизни пакета в очереди драйвера, миллисекунды.
///
/// Значение совпадает с умолчанием WinDivert 2.2.2 и задаётся явно, чтобы
/// поведение не зависело от версии драйвера.
pub const QUEUE_TIME_MS: u64 = 2_000;

/// Сколько пакетов `recv` может вернуть direct за один вызов.
///
/// Предел не даёт перегруженному источнику крутиться бесконечно: после него
/// возвращается `DivertError::Overloaded`, а все уже изъятые пакеты к этому
/// моменту отправлены.
pub const MAX_DIRECT_DRAIN: usize = 64;

/// Ошибка адаптера WinDivert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivertError {
    /// В фильтре есть внутренний NUL: строка не станет ANSI-фильтром.
    FilterNul,
    /// `WinDivertOpen` вернул null или `INVALID_HANDLE_VALUE`.
    Open,
    /// Драйвер сообщает версию, отличную от поддерживаемой.
    Version {
        /// Major-версия драйвера.
        major: u64,
        /// Minor-версия драйвера.
        minor: u64,
    },
    /// `WinDivertGetParam` или `WinDivertSetParam` вернул FALSE.
    Param(Param),
    /// `WinDivertRecv` вернул FALSE.
    Recv,
    /// `WinDivertSend` вернул FALSE.
    Send,
    /// Handle уже закрыт.
    Closed,
    /// Очередь in-flight переполнена; источник уступает драйверу.
    Overloaded,
}

impl fmt::Display for DivertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FilterNul => f.write_str("WinDivert filter contains an interior NUL byte"),
            Self::Open => f.write_str("WinDivertOpen failed"),
            Self::Version { major, minor } => write!(
                f,
                "WinDivert {major}.{minor} is not the supported {SUPPORTED_VERSION_MAJOR}.{SUPPORTED_VERSION_MINOR}"
            ),
            Self::Param(param) => write!(f, "WinDivert parameter {param} failed"),
            Self::Recv => f.write_str("WinDivertRecv failed"),
            Self::Send => f.write_str("WinDivertSend failed"),
            Self::Closed => f.write_str("WinDivert handle is closed"),
            Self::Overloaded => f.write_str("WinDivert adapter is overloaded"),
        }
    }
}

impl std::error::Error for DivertError {}

/// Счётчики адаптера для диагностики и тестов.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterStats {
    /// Пакеты, прочитанные из драйвера.
    pub captured: u64,
    /// Пакеты, возвращённые в сеть без обработки.
    pub direct: u64,
    /// Успешные `WinDivertSend`.
    pub sent: u64,
    /// Ошибки `recv`/`send`.
    pub errors: u64,
    /// Пакеты, переинжектированные при закрытии handle.
    pub reinjected_on_close: u64,
}

/// Таблица функций WinDivert, которую внедряет вызывающий код.
///
/// Production-загрузчик (`LoadLibraryW`/`GetProcAddress`) живёт в сервисном
/// слое: этот крейт объявляет только сигнатуры и никогда не ссылается на
/// символы WinDivert, поэтому тестовые бинарники линкуются без
/// `WinDivert.lib` и без `WinDivert.dll`.
#[derive(Clone, Copy)]
pub struct WinDivertBinding {
    /// `WinDivertOpen`.
    pub open: WinDivertOpenFn,
    /// `WinDivertRecv`.
    pub recv: WinDivertRecvFn,
    /// `WinDivertSend`.
    pub send: WinDivertSendFn,
    /// `WinDivertShutdown`.
    pub shutdown: WinDivertShutdownFn,
    /// `WinDivertClose`.
    pub close: WinDivertCloseFn,
    /// `WinDivertSetParam`.
    pub set_param: WinDivertSetParamFn,
    /// `WinDivertGetParam`.
    pub get_param: WinDivertGetParamFn,
}

impl WinDivertBinding {
    /// Собирает таблицу из уже загруженных указателей на функции.
    #[must_use]
    pub const fn new(
        open: WinDivertOpenFn,
        recv: WinDivertRecvFn,
        send: WinDivertSendFn,
        shutdown: WinDivertShutdownFn,
        close: WinDivertCloseFn,
        set_param: WinDivertSetParamFn,
        get_param: WinDivertGetParamFn,
    ) -> Self {
        Self {
            open,
            recv,
            send,
            shutdown,
            close,
            set_param,
            get_param,
        }
    }
}

impl fmt::Debug for WinDivertBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WinDivertBinding { .. }")
    }
}

/// Состояние одного handle.
struct Channel {
    /// Таблица функций драйвера.
    ffi: WinDivertBinding,
    /// Сырой handle; 0 означает «закрыт».
    handle: usize,
    /// Handle закрыт и больше не используется.
    closed: bool,
    /// Закрытие уже началось: повторный `close` и новые `recv`/`send`
    /// не должны трогать handle.
    closing: bool,
    /// `WinDivertRecv` выполняется прямо сейчас (мьютекс при этом не
    /// удерживается). `close` ждёт снятия флага, прежде чем закрыть handle.
    recv_in_flight: bool,
    /// Сколько пакетов разрешено держать между `recv` и `send`.
    capacity: usize,
    /// Изъятые, но ещё не возвращённые в сеть пакеты.
    pending: Vec<PacketRecord>,
    /// Сторож систематических ошибок.
    watchdog: Watchdog,
    /// Счётчики.
    stats: AdapterStats,
    /// Необязательный приёмник настоящих потерь очереди.
    metrics: Option<Arc<dyn Metrics + Send + Sync>>,
}

/// Разделяемое состояние источника и стока.
struct Shared {
    /// Само состояние под мьютексом: адаптер может использоваться из одного
    /// потока, но `Arc` требует `Send`, а вызовы не должны пересекаться.
    inner: Mutex<Channel>,
    /// Сигнал о смене `recv_in_flight`/`closing`: будит `close`, который ждёт
    /// возврата recv из FFI, и второй `close`, который ждёт первый.
    settled: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Channel> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn recv_packet(&self, buffer: &mut [u8]) -> Result<Option<PacketRecord>, DivertError> {
        let mut drained = 0usize;
        loop {
            // Фаза 1: снимок под мьютексом. Блокирующий WinDivertRecv идёт ниже
            // без мьютекса: иначе close() из другого потока не смог бы вызвать
            // WinDivertShutdown и остановка зависла бы на простаивающей машине.
            let (ffi, handle) = {
                let mut channel = self.lock();
                if channel.closed || channel.closing {
                    return Ok(None);
                }
                channel.recv_in_flight = true;
                (channel.ffi, channel.handle as Handle)
            };

            // Фаза 2: блокирующий вызов драйвера без мьютекса.
            let received = receive_ffi(ffi, handle, buffer);

            // Фаза 3: учёт результата под мьютексом.
            let mut channel = self.lock();
            let absorbed = absorb_recv(&mut channel, received, buffer, &mut drained);
            // Флаг снимается последним: close, разбуженный condvar, увидит либо
            // `true` (и продолжит ждать), либо уже переинжектированный пакет
            // в pending.
            channel.recv_in_flight = false;
            self.settled.notify_all();

            match absorbed {
                Absorbed::Done(result) => return result,
                Absorbed::Again => {}
            }
        }
    }

    /// Усыпляет вызывающего на `settled` до следующего изменения состояния.
    fn wait<'a>(&self, guard: MutexGuard<'a, Channel>) -> MutexGuard<'a, Channel> {
        self.settled
            .wait(guard)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Закрывает handle из любого потока, не удерживая мьютекс на блокирующем
    /// `WinDivertRecv`.
    ///
    /// Порядок: под мьютексом фиксируется намерение и снимается handle, затем
    /// `WinDivertShutdown(RECV)` вызывается **без** мьютекса (он будит
    /// заблокированный recv), затем под мьютексом переинжектируется очередь и
    /// handle закрывается. Когда recv не выполняется, порядок остаётся
    /// обычным: переинжекция → shutdown(RECV) → close.
    fn close_shared(&self) -> bool {
        let (ffi, handle, wake) = {
            let mut channel = self.lock();
            loop {
                if channel.closed {
                    return false;
                }
                if !channel.closing {
                    break;
                }
                // Второй close ждёт завершения первого: иначе он вернётся,
                // пока handle ещё открыт, и «ровно одно закрытие» перестанет
                // быть наблюдаемым для вызывающего.
                channel = self.wait(channel);
            }
            channel.closing = true;
            (channel.ffi, channel.handle, channel.recv_in_flight)
        };

        if wake && handle != 0 {
            // SAFETY: handle снят под мьютексом и ещё не закрыт; shutdown
            // разблокирует WinDivertRecv в другом потоке до close.
            let _ = unsafe { (ffi.shutdown)(handle as Handle, binding::shutdown::RECV) };
        }

        let mut channel = self.lock();
        // Барьер: WinDivertClose нельзя вызывать под выполняющимся
        // WinDivertRecv — драйвер вернул бы пакет уже закрытому handle.
        // Ждём, пока recv выйдет из FFI и положит пакет в pending; флаг
        // снимается после push, поэтому переинжекция ниже увидит его.
        while channel.recv_in_flight {
            channel = self.wait(channel);
        }
        finish_close(&mut channel, wake);
        self.settled.notify_all();
        true
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let channel = self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Источник не может быть удалён, пока его recv выполняется: поток
        // владеет объектом, поэтому здесь нет заблокированного вызова.
        close_channel(channel, false);
    }
}

/// Источник захваченных пакетов WinDivert.
pub struct WindowsPacketSource {
    shared: Arc<Shared>,
    buffer: Vec<u8>,
    filter: String,
}

impl WindowsPacketSource {
    /// Открывает handle с фильтром из `config` и таблицей `ffi`.
    ///
    /// Порядок вызовов: `WinDivertOpen` с фильтром, чтение версии драйвера,
    /// запись `QUEUE_LENGTH` и `QUEUE_TIME`. Любая ошибка открытия закрывает
    /// уже полученный handle.
    ///
    /// # Errors
    ///
    /// `DivertError::Open` — драйвер не открылся; `DivertError::Version` —
    /// версия отличается от 2.2; `DivertError::Param` — параметр не принят;
    /// `DivertError::FilterNul` — в фильтре есть NUL.
    pub fn open(ffi: WinDivertBinding, config: &ServiceConfig) -> Result<Self, DivertError> {
        Self::open_inner(ffi, config, None)
    }

    /// Открывает handle и публикует настоящие потери очереди в metrics.
    ///
    /// Opt-in путь: обычный Self::open остаётся без приёмника, поэтому
    /// существующие вызовы и тесты не меняются. В metrics уходит только
    /// adapter.queue_drops; overflow-direct потерей не считается.
    ///
    /// # Errors
    ///
    /// Те же, что у Self::open: ошибка открытия, версии, параметра или
    /// NUL в фильтре.
    pub fn open_with_metrics(
        ffi: WinDivertBinding,
        config: &ServiceConfig,
        metrics: Arc<dyn Metrics + Send + Sync>,
    ) -> Result<Self, DivertError> {
        Self::open_inner(ffi, config, Some(metrics))
    }

    fn open_inner(
        ffi: WinDivertBinding,
        config: &ServiceConfig,
        metrics: Option<Arc<dyn Metrics + Send + Sync>>,
    ) -> Result<Self, DivertError> {
        let filter = build_filter(config);
        let channel = open_channel(ffi, &filter, config, metrics)?;
        Ok(Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(channel),
                settled: Condvar::new(),
            }),
            buffer: vec![0; RECV_BUFFER_LEN],
            filter,
        })
    }

    /// Возвращает фильтр, с которым открыт handle.
    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Создаёт сток, использующий тот же handle.
    #[must_use]
    pub fn sink(&self) -> WindowsPacketSink {
        WindowsPacketSink {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Закрывает handle: будит заблокированный recv, переинжектирует очередь
    /// и освобождает драйвер.
    ///
    /// Идемпотентен и безопасен при вызове из другого потока во время
    /// блокирующего `recv`.
    pub fn close(&self) {
        self.shared.close_shared();
    }

    /// Возвращает `true`, пока handle принимает и отдаёт пакеты.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let channel = self.shared.lock();
        !(channel.closed || channel.closing)
    }

    /// Возвращает счётчики адаптера.
    #[must_use]
    pub fn stats(&self) -> AdapterStats {
        self.shared.lock().stats
    }
}

impl fmt::Debug for WindowsPacketSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsPacketSource")
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

impl PacketSource for WindowsPacketSource {
    type Error = DivertError;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        self.shared.recv_packet(&mut self.buffer)
    }
}

/// Сток пакетов обратно в сеть через WinDivert.
pub struct WindowsPacketSink {
    shared: Arc<Shared>,
}

impl WindowsPacketSink {
    /// Отправляет пакет, а при ошибке повторяет попытку с `original`.
    ///
    /// Так выполняется требование fail-open: если трансформированный пакет не
    /// принят драйвером, в сеть уходит исходный пакет без изменений.
    ///
    /// # Errors
    ///
    /// `DivertError::Send`, если не принят и исходный пакет;
    /// `DivertError::Closed`, если handle уже закрыт.
    pub fn send_with_fallback(
        &mut self,
        original: &PacketRecord,
        packet: &PacketRecord,
    ) -> Result<(), DivertError> {
        let mut channel = self.shared.lock();
        let result = match send_one(&mut channel, packet) {
            Ok(()) => Ok(()),
            Err(DivertError::Send) if packet != original => send_one(&mut channel, original),
            Err(error) => Err(error),
        };
        // Сторож мог начать закрытие под мьютексом; разбудить close, который
        // ждёт завершения чужого закрытия.
        self.shared.settled.notify_all();
        result
    }

    /// Закрывает общий handle. Идемпотентен и безопасен из другого потока.
    pub fn close(&self) {
        self.shared.close_shared();
    }

    /// Возвращает счётчики адаптера.
    #[must_use]
    pub fn stats(&self) -> AdapterStats {
        self.shared.lock().stats
    }
}

impl fmt::Debug for WindowsPacketSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsPacketSink").finish_non_exhaustive()
    }
}

impl PacketSink for WindowsPacketSink {
    type Error = DivertError;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        let mut channel = self.shared.lock();
        let result = send_one(&mut channel, packet);
        self.shared.settled.notify_all();
        result
    }
}

fn open_channel(
    ffi: WinDivertBinding,
    filter: &str,
    config: &ServiceConfig,
    metrics: Option<Arc<dyn Metrics + Send + Sync>>,
) -> Result<Channel, DivertError> {
    let filter_c = CString::new(filter).map_err(|_| DivertError::FilterNul)?;

    // SAFETY: filter_c — NUL-терминированная ANSI-строка, живущая до конца
    // вызова; сигнатура и типы совпадают с WinDivertOpen из binding.rs.
    let handle = unsafe {
        (ffi.open)(
            filter_c.as_ptr(),
            binding::layer::NETWORK,
            OPEN_PRIORITY,
            OPEN_FLAGS,
        )
    };
    if handle.is_null() || handle as usize == usize::MAX {
        return Err(DivertError::Open);
    }

    let mut channel = Channel {
        ffi,
        handle: handle as usize,
        closed: false,
        closing: false,
        recv_in_flight: false,
        capacity: config.queue.capacity.max(1) as usize,
        pending: Vec::new(),
        watchdog: Watchdog::default(),
        stats: AdapterStats::default(),
        metrics,
    };

    if let Err(error) = verify_version(&channel) {
        drop_handle(&mut channel, false);
        return Err(error);
    }

    for (param, value) in [
        (
            binding::param::QUEUE_LENGTH,
            u64::from(config.queue.capacity.max(1)),
        ),
        (binding::param::QUEUE_TIME, QUEUE_TIME_MS),
    ] {
        if !set_param(&channel, param, value) {
            drop_handle(&mut channel, false);
            return Err(DivertError::Param(param));
        }
    }

    Ok(channel)
}

fn verify_version(channel: &Channel) -> Result<(), DivertError> {
    let mut major = 0;
    let mut minor = 0;
    if !get_param(channel, binding::param::VERSION_MAJOR, &mut major) {
        return Err(DivertError::Param(binding::param::VERSION_MAJOR));
    }
    if !get_param(channel, binding::param::VERSION_MINOR, &mut minor) {
        return Err(DivertError::Param(binding::param::VERSION_MINOR));
    }
    if major != SUPPORTED_VERSION_MAJOR || minor != SUPPORTED_VERSION_MINOR {
        return Err(DivertError::Version { major, minor });
    }
    Ok(())
}

fn get_param(channel: &Channel, param: Param, value: &mut u64) -> bool {
    // SAFETY: value — валидный указатель на u64, handle открыт.
    (unsafe { (channel.ffi.get_param)(channel.handle as Handle, param, value) }) == binding::TRUE
}

fn set_param(channel: &Channel, param: Param, value: u64) -> bool {
    // SAFETY: handle открыт, типы параметров совпадают с WinDivertSetParam.
    (unsafe { (channel.ffi.set_param)(channel.handle as Handle, param, value) }) == binding::TRUE
}

/// Итог фазы 3 `recv`: вернуть результат или продолжить direct-разгрузку.
enum Absorbed {
    /// Источник завершает вызов с этим результатом.
    Done(Result<Option<PacketRecord>, DivertError>),
    /// Пакет изъят и отправлен direct; цикл читает следующий.
    Again,
}

/// Публикует одну настоящую потерю пакета в opt-in metrics.
///
/// Вызывается только там, где пакет уже изъят у драйвера и не может быть
/// доставлен. Overflow-direct сюда не относится: он пытается вернуть пакет в
/// сеть и не является потерей очереди.
fn count_lost_packet(channel: &Channel) {
    let Some(metrics) = &channel.metrics else {
        return;
    };
    // Метрики — внешний порт: паника sinks не должна разворачивать recv/close
    // и оставлять мьютекс состояния отравленным на середине учёта пакета.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        metrics.increment(ADAPTER_QUEUE_DROP_METRIC, 1);
    }));
}

/// Учитывает результат `WinDivertRecv`, уже удерживая мьютекс состояния.
///
/// Пакет, успешно вернувшийся во время закрытия, кладётся в `pending`, а не
/// отбрасывается: `finish_close` переинжектирует его после возврата из FFI.
fn absorb_recv(
    channel: &mut Channel,
    received: Option<(usize, Address)>,
    buffer: &[u8],
    drained: &mut usize,
) -> Absorbed {
    let Some((len, address)) = received else {
        if channel.closed || channel.closing {
            // Штатное завершение: WinDivertShutdown разбудил recv, и драйвер
            // вернул FALSE. Это не ошибка драйвера.
            return Absorbed::Done(Ok(None));
        }
        channel.stats.errors += 1;
        if channel.watchdog.feed(false) {
            close_channel(channel, false);
        }
        return Absorbed::Done(Err(DivertError::Recv));
    };

    channel.watchdog.feed(true);
    channel.stats.captured += 1;
    let len = len.min(buffer.len());
    let packet = PacketRecord::new(&buffer[..len], addr::to_packet_addr(&address));

    if channel.closed {
        // Драйвер вернул пакет уже закрытому handle: вернуть его некуда, это
        // настоящая потеря, а не overflow-direct.
        count_lost_packet(channel);
        return Absorbed::Done(Ok(None));
    }
    if channel.closing {
        // close уже начался и ждёт именно этот возврат: без push пакет был бы
        // потерян, поэтому очередь переинжектируется в finish_close.
        channel.pending.push(packet);
        return Absorbed::Done(Ok(None));
    }

    let direct = channel.pending.len() >= channel.capacity
        || packet.addr.impostor
        || packet.addr.loopback
        || packet.addr.direction != PacketDirection::Outbound;

    if !direct {
        channel.pending.push(packet.clone());
        return Absorbed::Done(Ok(Some(packet)));
    }

    channel.stats.direct += 1;
    // Пакет уже изъят из обычного пути, поэтому вернуть его нужно даже ценой
    // игнорирования ошибки: потерю пакета здесь не исправить.
    let _ = send_one(channel, &packet);

    *drained += 1;
    if *drained >= MAX_DIRECT_DRAIN {
        return Absorbed::Done(Err(DivertError::Overloaded));
    }
    Absorbed::Again
}

/// Выполняет один блокирующий `WinDivertRecv` без мьютекса состояния.
///
/// Возвращает `None`, если драйвер вернул FALSE. Вызывающий сам решает, была
/// это ошибка или штатное завершение после `WinDivertShutdown`.
fn receive_ffi(
    ffi: WinDivertBinding,
    handle: Handle,
    buffer: &mut [u8],
) -> Option<(usize, Address)> {
    let mut address = Address::default();
    let mut recv_len: u32 = 0;
    let buffer_len = u32::try_from(buffer.len()).ok()?;

    // SAFETY: buffer доступен для записи на buffer_len байт, recv_len и address
    // — валидные out-указатели, buffer живёт до конца вызова. handle не
    // закрывается параллельно: close сначала вызывает над ним
    // WinDivertShutdown (что и завершает этот вызов) и только потом
    // WinDivertClose.
    let ok = unsafe {
        (ffi.recv)(
            handle,
            buffer.as_mut_ptr().cast(),
            buffer_len,
            &mut recv_len,
            &mut address,
        )
    };

    if ok != binding::TRUE {
        return None;
    }
    Some((recv_len as usize, address))
}

/// Отправляет один пакет без учёта ошибок и очереди.
fn transmit(channel: &Channel, packet: &PacketRecord) -> Result<(), DivertError> {
    if channel.handle == 0 {
        return Err(DivertError::Closed);
    }

    let len = u32::try_from(packet.bytes.len()).map_err(|_| DivertError::Send)?;
    let checksums = checksum::inspect(&packet.bytes);
    let address = addr::from_packet_addr(&packet.addr, checksums);
    let mut send_len: u32 = 0;

    // SAFETY: bytes доступны только для чтения на len байт, address — валидный
    // указатель на Address, send_len — валидный out-указатель; handle открыт.
    let ok = unsafe {
        (channel.ffi.send)(
            channel.handle as Handle,
            packet.bytes.as_ptr().cast(),
            len,
            &mut send_len,
            &address,
        )
    };

    if ok == binding::TRUE {
        Ok(())
    } else {
        Err(DivertError::Send)
    }
}

fn send_one(channel: &mut Channel, packet: &PacketRecord) -> Result<(), DivertError> {
    if channel.closed || channel.closing {
        return Err(DivertError::Closed);
    }

    match transmit(channel, packet) {
        Ok(()) => {
            channel.watchdog.feed(true);
            channel.stats.sent += 1;
            forget_pending(channel, packet);
            Ok(())
        }
        Err(error) => {
            channel.stats.errors += 1;
            if channel.watchdog.feed(false) {
                close_channel(channel, false);
            }
            Err(error)
        }
    }
}

/// Убирает из очереди пакет, который только что ушёл в сеть.
///
/// Сначала ищется точное совпадение, затем — пакет того же захвата: стратегия
/// заменяет байты, но сохраняет метаданные, а синтетические пакеты не должны
/// снимать с очереди чужой захват.
fn forget_pending(channel: &mut Channel, packet: &PacketRecord) {
    if let Some(position) = channel
        .pending
        .iter()
        .position(|pending| pending.bytes == packet.bytes && pending.addr == packet.addr)
    {
        channel.pending.remove(position);
        return;
    }
    if let Some(position) = channel
        .pending
        .iter()
        .position(|pending| same_capture(&pending.addr, &packet.addr))
    {
        channel.pending.remove(position);
    }
}

fn same_capture(left: &PacketAddr, right: &PacketAddr) -> bool {
    left.timestamp != 0
        && left.timestamp == right.timestamp
        && left.if_idx == right.if_idx
        && left.sub_if_idx == right.sub_if_idx
        && left.direction == right.direction
}

/// Начинает закрытие из пути ошибки, уже удерживая мьютекс состояния.
///
/// Возвращает `true`, если именно этот вызов закрыл handle. Порядок обычный:
/// переинжекция очереди → shutdown(RECV) → close.
fn close_channel(channel: &mut Channel, already_shut_down: bool) -> bool {
    if channel.closed || channel.closing {
        return false;
    }
    channel.closing = true;
    finish_close(channel, already_shut_down);
    true
}

/// Переинжектирует очередь и закрывает handle.
///
/// Требует, чтобы `channel.closing` был выставлен вызывающим. Параметр
/// `already_shut_down` сообщает, что `WinDivertShutdown(RECV)` уже вызван без
/// мьютекса, чтобы разбудить блокирующий recv: тогда второй shutdown не нужен.
fn finish_close(channel: &mut Channel, already_shut_down: bool) {
    for packet in std::mem::take(&mut channel.pending) {
        if transmit(channel, &packet).is_ok() {
            channel.stats.reinjected_on_close += 1;
        } else {
            channel.stats.errors += 1;
            // Очередь уже изъята из драйвера, вернуть пакет не удалось:
            // это настоящая потеря.
            count_lost_packet(channel);
        }
    }

    channel.closed = true;
    drop_handle(channel, already_shut_down);
    channel.closing = false;
}

/// Освобождает handle без переинжекции очереди.
fn drop_handle(channel: &mut Channel, already_shut_down: bool) {
    if channel.handle == 0 {
        return;
    }
    let handle = channel.handle as Handle;
    let ffi = channel.ffi;

    if !already_shut_down {
        // SAFETY: handle открыт в open_channel и ещё не закрыт; shutdown будит
        // возможный блокирующий recv до close.
        let _ = unsafe { (ffi.shutdown)(handle, binding::shutdown::RECV) };
    }
    // SAFETY: handle закрывается ровно один раз; после вызова поле обнуляется.
    let _ = unsafe { (ffi.close)(handle) };
    channel.handle = 0;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use adpi_core::metric_names::ADAPTER_QUEUE_DROP_METRIC;
    use adpi_core::Metrics;

    use super::*;

    /// Счётчик, который запоминает только потери очереди.
    #[derive(Debug, Default)]
    struct CountingMetrics {
        queue_drops: AtomicU64,
    }

    impl CountingMetrics {
        fn queue_drops(&self) -> u64 {
            self.queue_drops.load(Ordering::Relaxed)
        }
    }

    impl Metrics for CountingMetrics {
        fn increment(&self, metric: &str, delta: u64) {
            if metric == ADAPTER_QUEUE_DROP_METRIC {
                self.queue_drops.fetch_add(delta, Ordering::Relaxed);
            }
        }

        fn observe(&self, _metric: &str, _value: Duration) {}
    }

    extern "C" fn stub_open(
        _filter: *const std::ffi::c_char,
        _layer: crate::binding::Layer,
        _priority: i16,
        _flags: u64,
    ) -> crate::binding::Handle {
        std::ptr::null_mut()
    }

    extern "C" fn stub_recv(
        _handle: crate::binding::Handle,
        _packet: *mut std::ffi::c_void,
        _packet_len: u32,
        _recv_len: *mut u32,
        _addr: *mut Address,
    ) -> crate::binding::Bool {
        binding::FALSE
    }

    extern "C" fn stub_send(
        _handle: crate::binding::Handle,
        _packet: *const std::ffi::c_void,
        _packet_len: u32,
        _send_len: *mut u32,
        _addr: *const Address,
    ) -> crate::binding::Bool {
        binding::FALSE
    }

    extern "C" fn stub_shutdown(
        _handle: crate::binding::Handle,
        _how: crate::binding::Shutdown,
    ) -> crate::binding::Bool {
        binding::TRUE
    }

    extern "C" fn stub_close(_handle: crate::binding::Handle) -> crate::binding::Bool {
        binding::TRUE
    }

    extern "C" fn stub_set_param(
        _handle: crate::binding::Handle,
        _param: crate::binding::Param,
        _value: u64,
    ) -> crate::binding::Bool {
        binding::FALSE
    }

    extern "C" fn stub_get_param(
        _handle: crate::binding::Handle,
        _param: crate::binding::Param,
        _value: *mut u64,
    ) -> crate::binding::Bool {
        binding::FALSE
    }

    fn stub_binding() -> WinDivertBinding {
        WinDivertBinding::new(
            stub_open,
            stub_recv,
            stub_send,
            stub_shutdown,
            stub_close,
            stub_set_param,
            stub_get_param,
        )
    }

    fn channel_with(metrics: Option<Arc<dyn Metrics + Send + Sync>>, closed: bool) -> Channel {
        Channel {
            ffi: stub_binding(),
            handle: 0x1000,
            closed,
            closing: false,
            recv_in_flight: false,
            capacity: 4,
            pending: Vec::new(),
            watchdog: Watchdog::default(),
            stats: AdapterStats::default(),
            metrics,
        }
    }

    #[test]
    fn a_packet_returned_by_ffi_after_close_counts_one_queue_drop() {
        // close не может завершиться, пока recv в полёте, поэтому защитная
        // ветка закрытого handle проверяется напрямую.
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), true);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Some((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(channel.stats.captured, 1);
        assert_eq!(counter.queue_drops(), 1);
    }

    #[test]
    fn a_failed_pending_reinject_on_close_counts_one_queue_drop() {
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), false);
        channel
            .pending
            .push(PacketRecord::new(vec![0x45; 20], PacketAddr::outbound()));

        finish_close(&mut channel, true);

        assert!(channel.closed);
        assert!(channel.pending.is_empty());
        assert_eq!(channel.stats.reinjected_on_close, 0);
        assert_eq!(counter.queue_drops(), 1);
    }

    #[test]
    fn an_overflow_direct_reinject_is_not_a_queue_drop() {
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), false);
        channel.capacity = 1;
        channel
            .pending
            .push(PacketRecord::new(vec![0x45; 20], PacketAddr::outbound()));
        let buffer = vec![0x46u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Some((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Again));
        assert_eq!(channel.stats.direct, 1);
        assert_eq!(
            counter.queue_drops(),
            0,
            "overflow direct is a reinjection attempt, not a lost queue entry"
        );
    }

    #[test]
    fn without_metrics_a_lost_packet_stays_silent() {
        let mut channel = channel_with(None, true);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Some((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(channel.stats.captured, 1);
    }

    /// Метрики, которые паникуют на каждом счётчике.
    struct PanicMetrics;

    impl Metrics for PanicMetrics {
        fn increment(&self, _metric: &str, _delta: u64) {
            panic!("metrics sink must not escape the adapter")
        }

        fn observe(&self, _metric: &str, _value: Duration) {}
    }

    #[test]
    fn a_panicking_metrics_sink_does_not_escape_recv_accounting() {
        let metrics: Arc<dyn Metrics + Send + Sync> = Arc::new(PanicMetrics);
        let mut channel = channel_with(Some(metrics), true);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Some((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(
            matches!(absorbed, Absorbed::Done(Ok(None))),
            "a metric panic must not change the recv result"
        );
        assert_eq!(channel.stats.captured, 1);
        assert!(!channel.recv_in_flight);
    }
}
