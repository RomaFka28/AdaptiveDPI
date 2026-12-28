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
//! * impostor и loopback не отдаются в pipeline, а сразу возвращаются в сеть;
//!   входящие TCP 80/443 отдаются в pipeline только как observer-свидетельство
//!   handshake и немедленно возвращаются в сеть теми же байтами, без pin. Их
//!   копия в pending — только loss tracking для reinject при close, не
//!   observation-очередь;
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
//! только для настоящих потерь. Потеря — пакет, возвращённый драйвером после
//! close, неудачная переинжекция очереди при close и неудачная direct-отправка
//! вытесненного, impostor- или loopback-пакета: он уже изъят у драйвера и
//! вернуть его нечем. Очередь, потерянная из-за close-timeout, тоже считается:
//! каждая запись, которую уже нельзя переинжектировать, — настоящая потеря.
//! Успешная direct-отправка вытесненного пакета потерей не считается.
//!
//! Мьютекс состояния **не** удерживается во время блокирующего
//! `WinDivertRecv`: `close` из другого потока сначала вызывает
//! `WinDivertShutdown(RECV)` без мьютекса, чтобы разбудить recv, затем ждёт
//! на condvar, пока recv вернётся из FFI и положит пакет в очередь, и только
//! после этого переинжектирует очередь и закрывает handle. Поэтому остановка
//! сервиса не зависает на простаивающей машине, а handle не закрывается под
//! выполняющимся `WinDivertRecv`.
//!
//! Сторож систематических ошибок закрывает handle по тому же барьеру: путь
//! `send` только помечает запрос под мьютексом, а закрытие идёт после
//! разблокировки через `close_shared`.
//!
//! # Отказ закрытия
//!
//! [`CloseOutcome::Failed`] означает, что recv не вышел из FFI за
//! [`CLOSE_WAIT_TIMEOUT`] (500 ms — бюджет fail-open из `docs/spec.md`).
//! Закрывать handle под живым recv нельзя, поэтому очередь в этот момент
//! учитывается как потерянная (`lost_after_close`), а handle остаётся
//! драйверу. Когда recv всё-таки вернётся, адаптер довершит закрытие и вернёт
//! последний пакет в сеть, но полагаться на это нельзя: композиция сервиса
//! обязана остановиться на `CloseOutcome::Failed` (завершить процесс), а не
//! продолжать работу с handle, из которого никто не читает, — иначе
//! перехваченные пакеты останутся изъятыми из сети.
//!
//! # Unsafe
//!
//! Все вызовы WinDivert идут через таблицу `WinDivertBinding`, поэтому тесты
//! подставляют mock и не загружают драйвер. Крейт не ссылается на символы
//! WinDivert и не открывает `WinDivert.dll`: production-загрузчик, который
//! заполнит таблицу через `LoadLibraryW`/`GetProcAddress`, ещё не написан —
//! это Task 14. Каждый `unsafe`-блок сопровождается SAFETY-комментарием.
//!
//! # Диагностика
//!
//! Каждый отказ WinDivert превращается в `DivertError` с кодом, который
//! `kernel32!GetLastError` читает из thread-local слота вызывающего потока.
//! Читать нужно сразу после `FALSE`: shutdown и close в пути очистки
//! заменили бы код, и `access denied` (5), `invalid image hash` (577) и
//! `service does not exist` (1060) стали бы неразличимы. Сбои до вызова
//! драйвера помечаются `NO_WIN32_CODE` и печатаются без «Win32 error 0».

use std::collections::VecDeque;
use std::ffi::CString;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use adpi_config::ServiceConfig;
use adpi_core::metric_names::ADAPTER_QUEUE_DROP_METRIC;
use adpi_core::{Metrics, PacketSink, PacketSource};
use adpi_model::{PacketAddr, PacketRecord};

use crate::addr;
use crate::binding::{
    self, Address, Handle, Param, WinDivertCloseFn, WinDivertGetLastErrorFn, WinDivertGetParamFn,
    WinDivertOpenFn, WinDivertRecvExFn, WinDivertRecvFn, WinDivertSendFn, WinDivertSetParamFn,
    WinDivertShutdownFn,
};
use crate::checksum;
use crate::filter::{build_filter, build_legacy_filter};
use crate::watchdog::Watchdog;

/// Максимальная длина IPv4-пакета, принимаемая за один `recv`.
pub const RECV_BUFFER_LEN: usize = 65_535;

/// Максимальный размер батча для `WinDivertRecvEx`.
pub const MAX_BATCH_SIZE: usize = adpi_config::QueueConfig::MAX_BATCH_SIZE as usize;

/// Win32 `ERROR_INVALID_PARAMETER`: используется для сужения fallback-фильтра.
const ERROR_INVALID_PARAMETER: u32 = 87;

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

/// Сколько `close` ждёт выхода `WinDivertRecv` из FFI, прежде чем сдаться.
///
/// Бюджет совпадает с требованием fail-open из `docs/spec.md` (≤500 ms
/// после остановки процесса): `WinDivertShutdown(RECV)` обычно будит recv за
/// микросекунды, а более долгое ожидание срывало бы fail-open и остановку
/// сервиса. Закрывать handle под выполняющимся recv всё равно нельзя.
pub const CLOSE_WAIT_TIMEOUT: Duration = Duration::from_millis(500);

/// Код, который попадает в [`DivertError`], если сбой произошёл до вызова
/// WinDivert (например, пакет длиннее `UINT`).
///
/// `GetLastError` в этом случае не читается, поэтому код равен нулю и
/// причиной Win32 не является. Настоящий отказ драйвера нулём не приходит:
/// по документации WinDivert сообщает причину через `GetLastError` при
/// `FALSE`. В диагностике такой код печатается как «the failure happened
/// before the WinDivert call», а не как «Win32 error 0».
pub const NO_WIN32_CODE: u32 = 0;

/// Сколько пакетов `recv` может вернуть direct за один вызов.
///
/// Предел не даёт перегруженному источнику крутиться бесконечно: после него
/// возвращается `DivertError::Overloaded`, а все уже изъятые пакеты к этому
/// моменту отправлены.
pub const MAX_DIRECT_DRAIN: usize = 64;

/// Ошибка адаптера WinDivert.
///
/// Каждый отказ Win32 несёт код `GetLastError`, снятый сразу после
/// неудачного вызова: без него `access denied`, `invalid image hash`
/// и отсутствующая служба драйвера выглядели бы одинаково.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivertError {
    /// В фильтре есть внутренний NUL: строка не станет ANSI-фильтром.
    FilterNul,
    /// `WinDivertOpen` вернул null или `INVALID_HANDLE_VALUE`.
    Open {
        /// Код `GetLastError`.
        code: u32,
    },
    /// Драйвер сообщает версию, отличную от поддерживаемой.
    Version {
        /// Major-версия драйвера.
        major: u64,
        /// Minor-версия драйвера.
        minor: u64,
    },
    /// `WinDivertGetParam` или `WinDivertSetParam` вернул FALSE.
    Param {
        /// Параметр, который не принят.
        param: Param,
        /// Код `GetLastError`.
        code: u32,
    },
    /// `WinDivertRecv` вернул FALSE.
    Recv {
        /// Код `GetLastError`; `NO_WIN32_CODE`, если драйвер не вызывался.
        code: u32,
    },
    /// `WinDivertSend` вернул FALSE.
    Send {
        /// Код `GetLastError`; `NO_WIN32_CODE`, если драйвер не вызывался.
        code: u32,
    },
    /// Handle уже закрыт.
    Closed,
    /// После отказа настройки WinDivertClose не подтвердил освобождение handle.
    CloseFailed,
    /// Очередь in-flight переполнена; источник уступает драйверу.
    Overloaded,
}

/// Причина Win32-кода в терминах действия оператора.
///
/// WinDivert возвращает системные `ERROR_*`, поэтому переводятся три кода,
/// которые ADR требует различать: права, подпись драйвера и отсутствующая
/// служба. Для остальных кодов остаётся только число.
#[must_use]
pub const fn win32_reason(code: u32) -> Option<&'static str> {
    match code {
        binding::win32_error::ACCESS_DENIED => {
            Some("access denied: the driver requires administrator rights")
        }
        binding::win32_error::INVALID_IMAGE_HASH => {
            Some("invalid image hash: the driver signature is not trusted")
        }
        binding::win32_error::SERVICE_DOES_NOT_EXIST => {
            Some("service does not exist: the WinDivert driver is not installed")
        }
        _ => None,
    }
}

/// Дописывает `Win32 error N` и, если код известен, его причину.
///
/// [`NO_WIN32_CODE`] не печатается как «Win32 error 0»: нулевой код
/// означает сбой до вызова драйвера, и оператору нужен именно этот факт,
/// а не бессмысленный номер. Формулировка фиксирована тестом.
fn write_win32_code(f: &mut fmt::Formatter<'_>, code: u32) -> fmt::Result {
    if code == NO_WIN32_CODE {
        return f.write_str(": the failure happened before the WinDivert call");
    }
    write!(f, ": Win32 error {code}")?;
    match win32_reason(code) {
        Some(reason) => write!(f, " ({reason})"),
        None => Ok(()),
    }
}

impl fmt::Display for DivertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FilterNul => f.write_str("WinDivert filter contains an interior NUL byte"),
            Self::Open { code } => {
                f.write_str("WinDivertOpen failed")?;
                write_win32_code(f, *code)
            }
            Self::Version { major, minor } => write!(
                f,
                "WinDivert {major}.{minor} is not the supported {SUPPORTED_VERSION_MAJOR}.{SUPPORTED_VERSION_MINOR}"
            ),
            Self::Param { param, code } => {
                write!(f, "WinDivert parameter {param} failed")?;
                write_win32_code(f, *code)
            }
            Self::Recv { code } => {
                f.write_str("WinDivertRecv failed")?;
                write_win32_code(f, *code)
            }
            Self::Send { code } => {
                f.write_str("WinDivertSend failed")?;
                write_win32_code(f, *code)
            }
            Self::Closed => f.write_str("WinDivert handle is closed"),
            Self::CloseFailed => f.write_str("WinDivertClose failed during adapter initialization"),
            Self::Overloaded => f.write_str("WinDivert adapter is overloaded"),
        }
    }
}

impl std::error::Error for DivertError {}

/// Итог попытки закрыть handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseOutcome {
    /// Handle закрыт этим вызовом; очередь переинжектирована.
    Closed,
    /// Handle уже был закрыт раньше, вызов ничего не сделал.
    AlreadyClosed,
    /// Закрытие не уложилось в [`CLOSE_WAIT_TIMEOUT`]: recv не вышел из FFI.
    ///
    /// Handle намеренно оставлен драйверу, а очередь учтена как потерянная.
    /// Композиция сервиса обязана на этом остановиться (завершить процесс), а
    /// не продолжать работу с handle, из которого никто не читает: иначе
    /// перехваченные пакеты останутся изъятыми из сети.
    Failed,
}

impl CloseOutcome {
    /// Возвращает `true`, если handle больше не используется адаптером.
    #[must_use]
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed | Self::AlreadyClosed)
    }

    /// Возвращает `true`, если закрытие не удалось.
    #[must_use]
    pub const fn is_failed(self) -> bool {
        matches!(self, Self::Failed)
    }
}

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
    /// Пакеты, которые не удалось вернуть в сеть.
    ///
    /// Сюда попадают пакеты, пришедшие после закрытия handle, очередь,
    /// которая осталась не переинжектированной, когда закрытие сдалось по
    /// [`CLOSE_WAIT_TIMEOUT`], и overflow-direct пакет, который драйвер
    /// отклонил при немедленной отправке. Потеря учитывается здесь, а не
    /// исчезает молча.
    pub lost_after_close: u64,
    /// `WinDivertShutdown` вернул FALSE: recv мог не проснуться.
    pub shutdown_failures: u64,
    /// `close` не дождался выхода recv из FFI за [`CLOSE_WAIT_TIMEOUT`].
    pub close_timeouts: u64,
}

impl AdapterStats {
    /// Пакеты, потерянные из-за закрытия handle.
    #[must_use]
    pub const fn lost_after_close(&self) -> u64 {
        self.lost_after_close
    }

    /// Сбои `WinDivertShutdown`.
    #[must_use]
    pub const fn shutdown_failures(&self) -> u64 {
        self.shutdown_failures
    }

    /// Закрытия, сдавшиеся по [`CLOSE_WAIT_TIMEOUT`].
    #[must_use]
    pub const fn close_timeouts(&self) -> u64 {
        self.close_timeouts
    }

    /// Пары «имя метрики, значение» для локального sink метрик.
    ///
    /// Порядок фиксирован: потерянные пакеты, сдавшиеся закрытия, сбои
    /// shutdown. Имена совпадают с константами `crate::metrics`, поэтому
    /// Task 13 пишет те же счётчики, что читает диагностика.
    #[must_use]
    pub const fn adapter_metrics(&self) -> [(&'static str, u64); 3] {
        [
            (crate::metrics::LOST_PACKET_METRIC, self.lost_after_close),
            (crate::metrics::CLOSE_TIMEOUT_METRIC, self.close_timeouts),
            (
                crate::metrics::SHUTDOWN_FAILURE_METRIC,
                self.shutdown_failures,
            ),
        ]
    }
}

/// Таблица функций WinDivert, которую внедряет вызывающий код.
///
/// Runtime-разрешение символов живёт в `crate::windivert_loader`: он загружает
/// `WinDivert.dll` через `LoadLibraryExW`, заполняет таблицу через
/// `GetProcAddress` и остаётся владельцем модуля. Адаптер получает таблицу от
/// вызывающего кода и сам ничего не загружает. Крейт объявляет только
/// сигнатуры и не содержит `#[link]`, поэтому тестовые бинарники линкуются
/// без `WinDivert.lib` и без `WinDivert.dll`.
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
    /// `GetLastError` из `kernel32`, а не экспорт WinDivert.
    ///
    /// Возвращает код последней ошибки вызывающего потока. WinDivert при
    /// отказе выставляет этот слот и возвращает `FALSE`, поэтому адаптер
    /// читает код сразу после отказа, пока другой Win32-вызов в том же
    /// потоке его не заменил.
    pub get_last_error: WinDivertGetLastErrorFn,
    /// Опциональный `WinDivertRecvEx` для батчевого чтения.
    pub recv_ex: Option<WinDivertRecvExFn>,
}

impl WinDivertBinding {
    /// Собирает таблицу из уже загруженных указателей на функции.
    ///
    /// Последний указатель — `GetLastError` из `kernel32`: будущий загрузчик
    /// возьмёт его адрес так же, как адреса функций драйвера.
    #[allow(clippy::too_many_arguments)] // Таблица ровно из восьми C-указателей.
    #[must_use]
    pub const fn new(
        open: WinDivertOpenFn,
        recv: WinDivertRecvFn,
        send: WinDivertSendFn,
        shutdown: WinDivertShutdownFn,
        close: WinDivertCloseFn,
        set_param: WinDivertSetParamFn,
        get_param: WinDivertGetParamFn,
        get_last_error: WinDivertGetLastErrorFn,
    ) -> Self {
        Self {
            open,
            recv,
            send,
            shutdown,
            close,
            set_param,
            get_param,
            get_last_error,
            recv_ex: None,
        }
    }

    /// Подключает `WinDivertRecvEx` для батчевого чтения.
    #[must_use]
    pub const fn with_recv_ex(mut self, recv_ex: WinDivertRecvExFn) -> Self {
        self.recv_ex = Some(recv_ex);
        self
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
    /// Канал больше не используется. Результат закрытия хранится отдельно.
    closed: bool,
    /// Ошибка WinDivertClose или тайм-аут, в том числе при закрытии watchdog.
    sticky_close_failure: Arc<AtomicBool>,
    /// Закрытие уже началось: повторный `close` и новые `recv`/`send`
    /// не должны трогать handle.
    closing: bool,
    /// `WinDivertRecv` выполняется прямо сейчас (мьютекс при этом не
    /// удерживается). `close` ждёт снятия флага, прежде чем закрыть handle.
    recv_in_flight: bool,
    /// Закрытие сдалось по [`CLOSE_WAIT_TIMEOUT`].
    ///
    /// Handle в этом случае намеренно остаётся открытым: `WinDivertClose` под
    /// выполняющимся recv закрыл бы handle под возвращающимся пакетом.
    close_failed: bool,
    /// Сколько пакетов разрешено держать между `recv` и `send`.
    capacity: usize,
    /// Изъятые, но ещё не возвращённые в сеть пакеты.
    pending: VecDeque<PacketRecord>,
    /// Остаток батча `WinDivertRecvEx`, ещё не переданный в `pipeline`.
    staged_batch: VecDeque<PacketRecord>,
    /// Успех в одном направлении не сбрасывает ошибки другого.
    recv_watchdog: Watchdog,
    send_watchdog: Watchdog,
    /// Счётчики.
    stats: AdapterStats,
    /// Opt-in приёмник настоящих потерь очереди.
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
    /// Закрытие хоть раз сдалось по таймауту.
    ///
    /// В отличие от транзиентного `Channel::close_failed`, который снимается,
    /// когда recv всё-таки вернулся и довершил закрытие, этот флаг не
    /// сбрасывается никогда. Композиция обязана видеть отказ даже тогда, когда
    /// следующий `try_close` уже отвечает `AlreadyClosed`.
    sticky_close_failure: Arc<AtomicBool>,
}

impl Shared {
    fn new(channel: Channel) -> Self {
        Self {
            sticky_close_failure: Arc::clone(&channel.sticky_close_failure),
            inner: Mutex::new(channel),
            settled: Condvar::new(),
        }
    }

    fn mark_close_failed_sticky(&self) {
        self.sticky_close_failure.store(true, Ordering::SeqCst);
    }

    fn close_failed_sticky(&self) -> bool {
        self.sticky_close_failure.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, Channel> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn recv_packet(
        &self,
        buffer: &mut [u8],
        addrs: &mut [Address],
    ) -> Result<Option<PacketRecord>, DivertError> {
        let mut drained = 0usize;
        loop {
            {
                let mut channel = self.lock();
                if let Some(packet) = channel.staged_batch.pop_front() {
                    if channel.closed {
                        channel.stats.lost_after_close += 1;
                        count_lost_packet(&channel);
                        return Ok(None);
                    }
                    if channel.closing || channel.close_failed {
                        channel.pending.push_back(packet);
                        continue;
                    }
                    let absorbed = absorb_packet(&mut channel, packet, &mut drained);
                    if channel.close_failed {
                        channel.close_failed = false;
                        close_channel(&mut channel, false);
                    }
                    self.settled.notify_all();
                    match absorbed {
                        Absorbed::Done(result) => return result,
                        Absorbed::Again => continue,
                    }
                }
            }

            // Фаза 1: снимок под мьютексом. Блокирующий WinDivertRecv идёт ниже
            // без мьютекса: иначе close() из другого потока не смог бы вызвать
            // WinDivertShutdown и остановка зависла бы на простаивающей машине.
            let (ffi, handle) = {
                let mut channel = self.lock();
                if channel.closed || channel.closing || channel.close_failed {
                    return Ok(None);
                }
                channel.recv_in_flight = true;
                (channel.ffi, channel.handle as Handle)
            };

            // Фаза 2: блокирующий вызов драйвера без мьютекса.
            let received = if addrs.len() > 1 {
                if let Some(recv_ex) = ffi.recv_ex {
                    receive_batch_ffi(ffi, recv_ex, handle, buffer, addrs)
                } else {
                    receive_ffi(ffi, handle, buffer).map(|(len, addr)| {
                        vec![PacketRecord::new(
                            &buffer[..len.min(buffer.len())],
                            addr::to_packet_addr(&addr),
                        )]
                    })
                }
            } else {
                receive_ffi(ffi, handle, buffer).map(|(len, addr)| {
                    vec![PacketRecord::new(
                        &buffer[..len.min(buffer.len())],
                        addr::to_packet_addr(&addr),
                    )]
                })
            };

            // Фаза 3: учёт результата под мьютексом.
            let mut channel = self.lock();
            let absorbed = match received {
                Ok(packets) => {
                    channel.recv_watchdog.feed(true);
                    let count = packets.len() as u64;
                    channel.stats.captured += count;
                    let mut packets = packets.into_iter();
                    match packets.next() {
                        None => Absorbed::Again,
                        Some(_) if channel.closed => {
                            channel.stats.lost_after_close += count;
                            count_lost_packets(&channel, count);
                            Absorbed::Done(Ok(None))
                        }
                        Some(first) if channel.closing || channel.close_failed => {
                            channel.pending.push_back(first);
                            channel.pending.extend(packets);
                            Absorbed::Done(Ok(None))
                        }
                        Some(first) => {
                            channel.staged_batch.extend(packets);
                            absorb_packet(&mut channel, first, &mut drained)
                        }
                    }
                }
                Err(code) => {
                    if channel.closed || channel.closing || channel.close_failed {
                        Absorbed::Done(Ok(None))
                    } else {
                        channel.stats.errors += 1;
                        if channel.recv_watchdog.feed(false) {
                            close_channel(&mut channel, false);
                        }
                        Absorbed::Done(Err(DivertError::Recv { code }))
                    }
                }
            };
            // Флаг снимается последним: close, разбуженный condvar, увидит либо
            // `true` (и продолжит ждать), либо уже переинжектированный пакет
            // в pending.
            channel.recv_in_flight = false;
            // Закрытие, сдавшееся по таймауту, довершается здесь: FFI уже
            // вернулся, поэтому WinDivertClose больше не идёт под живым recv.
            if channel.close_failed {
                channel.close_failed = false;
                close_channel(&mut channel, false);
            }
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
    ///
    /// Этим же путём идёт закрытие по сторожу из `send`: вызывающий
    /// отпускает мьютекс и вызывает `close_shared`, поэтому барьер recv
    /// одинаков для явного close и для watchdog.
    ///
    /// Возвращает [`CloseOutcome`]. Если recv не вышел из FFI за
    /// [`CLOSE_WAIT_TIMEOUT`], handle не закрывается: об этом сообщает
    /// `close_timeouts`, а `close_failed` прекращает новые
    /// `recv`/`send`. Возврат recv после такого отказа довершает
    /// закрытие (см. `recv_packet`).
    fn close_shared(&self) -> CloseOutcome {
        let (ffi, handle, wake) = {
            let mut channel = self.lock();
            loop {
                if channel.closed {
                    if channel.handle != 0 {
                        return CloseOutcome::Failed;
                    }
                    return CloseOutcome::AlreadyClosed;
                }
                if channel.close_failed {
                    self.mark_close_failed_sticky();
                    return CloseOutcome::Failed;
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

        let mut shutdown_failed = false;
        if wake && handle != 0 {
            // SAFETY: handle снят под мьютексом и ещё не закрыт; shutdown
            // разблокирует WinDivertRecv в другом потоке до close.
            if unsafe { (ffi.shutdown)(handle as Handle, binding::shutdown::RECV) } != binding::TRUE
            {
                shutdown_failed = true;
            }
        }

        let mut channel = self.lock();
        if shutdown_failed {
            channel.stats.shutdown_failures += 1;
        }
        // Барьер: WinDivertClose нельзя вызывать под выполняющимся
        // WinDivertRecv — драйвер вернул бы пакет уже закрытому handle.
        // Ждём, пока recv выйдет из FFI и положит пакет в pending; флаг
        // снимается после push, поэтому переинжекция ниже увидит его.
        let deadline = Instant::now() + CLOSE_WAIT_TIMEOUT;
        while channel.recv_in_flight {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                // recv не проснулся: закрывать handle под ним нельзя, поэтому
                // закрытие сдаётся и оставляет handle драйверу. Очередь
                // вернуть уже нечем, поэтому она учитывается как потерянная
                // и не удерживается в памяти.
                let lost = u64::try_from(channel.pending.len() + channel.staged_batch.len())
                    .unwrap_or(u64::MAX);
                channel.stats.lost_after_close += lost;
                count_lost_packets(&channel, lost);
                channel.pending.clear();
                channel.staged_batch.clear();
                channel.stats.close_timeouts += 1;
                channel.closing = false;
                channel.close_failed = true;
                self.mark_close_failed_sticky();
                self.settled.notify_all();
                return CloseOutcome::Failed;
            }
            let (guard, _) = self
                .settled
                .wait_timeout(channel, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            channel = guard;
        }
        finish_close(&mut channel, wake);
        self.settled.notify_all();
        if channel.handle == 0 {
            CloseOutcome::Closed
        } else {
            CloseOutcome::Failed
        }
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
    addrs: Vec<Address>,
    filter: String,
}

impl WindowsPacketSource {
    /// Открывает handle с фильтром из `config` и таблицей `ffi`.
    ///
    /// Порядок вызовов: `WinDivertOpen` с фильтром, чтение версии драйвера,
    /// запись `QUEUE_LENGTH` и `QUEUE_TIME`. Любая ошибка открытия закрывает
    /// уже полученный handle, а код `GetLastError` сохраняется в ошибке.
    ///
    /// Длина очереди зажимается в диапазон драйвера
    /// ([`binding::param_range`]): конфигурация разрешает до 65 536 пакетов, а
    /// WinDivert 2.2.2 принимает `WINDIVERT_PARAM_QUEUE_LENGTH` только в
    /// 32..=16 384. Предел in-flight очереди адаптера остаётся по
    /// конфигурации: драйвер ограничивает только собственную очередь.
    ///
    /// # Errors
    ///
    /// `DivertError::Open` — драйвер не открылся (с кодом Win32);
    /// `DivertError::Version` — версия отличается от 2.2;
    /// `DivertError::Param` — параметр не принят (с кодом Win32);
    /// `DivertError::CloseFailed` — откат настройки не смог закрыть handle,
    /// библиотека должна остаться загруженной до завершения процесса;
    /// `DivertError::FilterNul` — в фильтре есть NUL.
    pub fn open(ffi: WinDivertBinding, config: &ServiceConfig) -> Result<Self, DivertError> {
        Self::open_inner(ffi, config, build_filter(config), None)
    }

    /// Открывает handle и публикует настоящие потери очереди в metrics.
    ///
    /// Opt-in путь: обычный `open` остаётся без приёмника, поэтому
    /// существующие вызовы и тесты не меняются. В metrics уходит только
    /// `adapter.queue_drops`: неудачная direct-отправка вытесненного,
    /// impostor- или loopback-пакета — настоящая потеря, а успешная
    /// overflow-direct — нет.
    ///
    /// # Errors
    ///
    /// Те же, что у `open`: ошибка открытия, версии, параметра или NUL в
    /// фильтре.
    pub fn open_with_metrics(
        ffi: WinDivertBinding,
        config: &ServiceConfig,
        metrics: Arc<dyn Metrics + Send + Sync>,
    ) -> Result<Self, DivertError> {
        Self::open_inner(ffi, config, build_filter(config), Some(metrics))
    }

    /// Открывает handle с фильтром, который уже построил composition root.
    ///
    /// Production-фабрика строит фильтр из того же `ServiceConfig`, который
    /// передаёт сюда, поэтому opt-in `filter.narrow_inbound` не может
    /// потеряться между бандлом и `WinDivertOpen`. Fallback на широкий
    /// фильтр по-прежнему выводится из `config`.
    pub(crate) fn open_with_filter(
        ffi: WinDivertBinding,
        config: &ServiceConfig,
        filter: String,
        metrics: Arc<dyn Metrics + Send + Sync>,
    ) -> Result<Self, DivertError> {
        Self::open_inner(ffi, config, filter, Some(metrics))
    }

    fn open_inner(
        ffi: WinDivertBinding,
        config: &ServiceConfig,
        narrow: String,
        metrics: Option<Arc<dyn Metrics + Send + Sync>>,
    ) -> Result<Self, DivertError> {
        let (filter, channel) = match open_channel(ffi, &narrow, config, metrics.clone()) {
            Ok(channel) => (narrow, channel),
            Err(DivertError::Open { code }) if code == ERROR_INVALID_PARAMETER => {
                // Only filter syntax errors (ERROR_INVALID_PARAMETER) fall back
                // once to the legacy filter that shipped before M7. Permission,
                // driver signature, or missing-service errors must fail fast.
                let legacy = build_legacy_filter(config);
                if legacy == narrow {
                    return Err(DivertError::Open { code });
                }
                let channel = open_channel(ffi, &legacy, config, metrics)?;
                (legacy, channel)
            }
            Err(error) => return Err(error),
        };
        let batch_size = config.queue.effective_batch_size() as usize;
        let buffer_len = RECV_BUFFER_LEN.max(batch_size * 2048);
        Ok(Self {
            shared: Arc::new(Shared::new(channel)),
            buffer: vec![0; buffer_len],
            addrs: vec![Address::default(); batch_size],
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
    /// блокирующего `recv`. Итог не возвращается; для композиции
    /// сервиса используйте `try_close`: `CloseOutcome::Failed` требует
    /// остановки процесса.
    pub fn close(&self) {
        let _ = self.shared.close_shared();
    }

    /// Возвращает `true`, пока handle принимает и отдаёт пакеты.
    ///
    /// `false` после закрытия, во время закрытия и после того, как закрытие
    /// сдалось по таймауту.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let channel = self.shared.lock();
        !(channel.closed || channel.closing || channel.close_failed)
    }

    /// Закрывает handle и сообщает итог.
    ///
    /// Этим методом должен пользоваться сервисный слой:
    /// `CloseOutcome::Failed` требует остановки, а не продолжения работы с
    /// handle, из которого никто не читает.
    pub fn try_close(&self) -> CloseOutcome {
        self.shared.close_shared()
    }

    /// Возвращает `true`, если закрытие сдалось по таймауту.
    #[must_use]
    pub fn close_failed(&self) -> bool {
        self.shared.lock().close_failed
    }

    /// Возвращает `true`, если закрытие хоть раз сдалось по таймауту.
    ///
    /// Флаг липкий: возврат recv и последующее успешное закрытие его не
    /// сбрасывают, поэтому композиция не примет `AlreadyClosed` за норму.
    #[must_use]
    pub fn close_failed_sticky(&self) -> bool {
        self.shared.close_failed_sticky()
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
        self.shared.recv_packet(&mut self.buffer, &mut self.addrs)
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
        let (result, watchdog_close) = {
            let mut channel = self.shared.lock();
            let result = match send_one(&mut channel, packet) {
                Ok(()) => Ok(()),
                Err(DivertError::Send { .. }) if packet != original => {
                    send_one(&mut channel, original)
                }
                Err(error) => Err(error),
            };
            // Обе попытки — одна операция. Успех оригинала сбрасывает серию.
            let watchdog_close = record_send_result(&mut channel, &result);
            // Разбудить close, который ждёт завершения чужого закрытия.
            self.shared.settled.notify_all();
            (result, watchdog_close)
        };
        if watchdog_close {
            // Сторож требует закрыть handle: общий барьер recv, без мьютекса.
            self.shared.close_shared();
        }
        result
    }

    /// Закрывает общий handle. Идемпотентен и безопасен из другого потока.
    pub fn close(&self) {
        let _ = self.shared.close_shared();
    }

    /// Закрывает handle и сообщает итог.
    ///
    /// Этим методом должен пользоваться сервисный слой:
    /// `CloseOutcome::Failed` требует остановки, а не продолжения работы с
    /// handle, из которого никто не читает.
    pub fn try_close(&self) -> CloseOutcome {
        self.shared.close_shared()
    }

    /// Возвращает `true`, пока handle принимает пакеты.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let channel = self.shared.lock();
        !(channel.closed || channel.closing || channel.close_failed)
    }

    /// Возвращает `true`, если закрытие сдалось по таймауту.
    #[must_use]
    pub fn close_failed(&self) -> bool {
        self.shared.lock().close_failed
    }

    /// Возвращает `true`, если закрытие хоть раз сдалось по таймауту.
    ///
    /// Флаг липкий и не сбрасывается возвратом recv или последующим закрытием.
    #[must_use]
    pub fn close_failed_sticky(&self) -> bool {
        self.shared.close_failed_sticky()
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
        let (result, watchdog_close) = {
            let mut channel = self.shared.lock();
            let result = send_one(&mut channel, packet);
            let watchdog_close = record_send_result(&mut channel, &result);
            self.shared.settled.notify_all();
            (result, watchdog_close)
        };
        if watchdog_close {
            // Сторож требует закрыть handle: общий барьер recv, без мьютекса.
            self.shared.close_shared();
        }
        result
    }

    fn send_parts(&mut self, bytes: &[u8], addr: &PacketAddr) -> Result<(), Self::Error> {
        let (result, watchdog_close) = {
            let mut channel = self.shared.lock();
            let result = send_parts_one(&mut channel, bytes, addr);
            let watchdog_close = record_send_result(&mut channel, &result);
            self.shared.settled.notify_all();
            (result, watchdog_close)
        };
        if watchdog_close {
            // Сторож требует закрыть handle: общий барьер recv, без мьютекса.
            self.shared.close_shared();
        }
        result
    }

    fn discard(&mut self, packet: &PacketRecord) {
        let mut channel = self.shared.lock();
        forget_pending(&mut channel, packet);
        self.shared.settled.notify_all();
    }
}

fn open_channel(
    ffi: WinDivertBinding,
    filter: &str,
    config: &ServiceConfig,
    metrics: Option<Arc<dyn Metrics + Send + Sync>>,
) -> Result<Channel, DivertError> {
    let filter_c = filter_cstring(filter)?;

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
        // Код читается до drop_handle: shutdown/close перезаписали бы его.
        return Err(DivertError::Open {
            code: last_error(ffi),
        });
    }

    let channel = Channel {
        ffi,
        handle: handle as usize,
        closed: false,
        closing: false,
        recv_in_flight: false,
        close_failed: false,
        sticky_close_failure: Arc::new(AtomicBool::new(false)),
        capacity: config.queue.capacity.max(1) as usize,
        pending: VecDeque::new(),
        staged_batch: VecDeque::new(),
        recv_watchdog: Watchdog::default(),
        send_watchdog: Watchdog::default(),
        stats: AdapterStats::default(),
        metrics,
    };

    if let Err(error) = verify_version(&channel) {
        return Err(rollback_open(channel, error));
    }

    for (param, value) in [
        (
            binding::param::QUEUE_LENGTH,
            effective_queue_length(config.queue.capacity),
        ),
        (binding::param::QUEUE_TIME, QUEUE_TIME_MS),
    ] {
        if let Err(error) = set_param(&channel, param, value) {
            return Err(rollback_open(channel, error));
        }
    }

    Ok(channel)
}

fn rollback_open(mut channel: Channel, error: DivertError) -> DivertError {
    drop_handle(&mut channel, false);
    if channel.handle == 0 {
        error
    } else {
        DivertError::CloseFailed
    }
}

fn verify_version(channel: &Channel) -> Result<(), DivertError> {
    let major = get_param(channel, binding::param::VERSION_MAJOR)?;
    let minor = get_param(channel, binding::param::VERSION_MINOR)?;
    if major != SUPPORTED_VERSION_MAJOR || minor != SUPPORTED_VERSION_MINOR {
        return Err(DivertError::Version { major, minor });
    }
    Ok(())
}

/// Читает код последнего отказа драйвера.
///
/// `GetLastError` возвращает значение thread-local слота вызывающего
/// потока, которое выставил упавший вызов WinDivert. Читать можно только
/// сразу после `FALSE`: любой следующий Win32-вызов в этом потоке может
/// заменить код.
fn last_error(ffi: WinDivertBinding) -> u32 {
    // SAFETY: GetLastError не принимает аргументов и не трогает память
    // вызывающего.
    unsafe { (ffi.get_last_error)() }
}

fn get_param(channel: &Channel, param: Param) -> Result<u64, DivertError> {
    let mut value = 0u64;
    // SAFETY: value — валидный указатель на u64, handle открыт.
    let ok = unsafe { (channel.ffi.get_param)(channel.handle as Handle, param, &mut value) };
    if ok == binding::TRUE {
        Ok(value)
    } else {
        // Код читается сразу: дальнейшая очистка перезаписала бы его.
        Err(DivertError::Param {
            param,
            code: last_error(channel.ffi),
        })
    }
}

fn set_param(channel: &Channel, param: Param, value: u64) -> Result<(), DivertError> {
    // SAFETY: handle открыт, типы параметров совпадают с WinDivertSetParam.
    let ok = unsafe { (channel.ffi.set_param)(channel.handle as Handle, param, value) };
    if ok == binding::TRUE {
        Ok(())
    } else {
        Err(DivertError::Param {
            param,
            code: last_error(channel.ffi),
        })
    }
}

/// Преобразует ANSI-фильтр в `CString` для `WinDivertOpen`.
///
/// Единственное место, где строка фильтра становится C-строкой: интерьерный
/// NUL — это [`DivertError::FilterNul`], а не обрезанный фильтр.
///
/// # Errors
///
/// `DivertError::FilterNul`, если внутри фильтра есть NUL.
pub fn filter_cstring(filter: &str) -> Result<CString, DivertError> {
    CString::new(filter).map_err(|_| DivertError::FilterNul)
}

/// Приводит длину очереди из конфигурации к диапазону драйвера.
///
/// Конфигурация разрешает `64..=65 536`, а WinDivert 2.2.2 принимает
/// `WINDIVERT_PARAM_QUEUE_LENGTH` только в `32..=16 384`: значение вне
/// диапазона заставляет `WinDivertSetParam` вернуть `FALSE`
/// (`ERROR_INVALID_PARAMETER`), и handle не открывается. Значение поэтому
/// зажимается, а не отклоняется: отказ открыть handle означал бы, что трафик
/// пойдёт без обработки.
#[must_use]
pub fn effective_queue_length(requested: u32) -> u64 {
    u64::from(requested).clamp(
        binding::param_range::QUEUE_LENGTH_MIN,
        binding::param_range::QUEUE_LENGTH_MAX,
    )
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
/// доставлен: возврат после close, неудачная переинжекция при close и
/// неудачная direct-отправка вытесненного/impostor/loopback пакета. Успешная
/// overflow-direct пытается вернуть пакет в сеть и потерей не является.
fn count_lost_packet(channel: &Channel) {
    count_lost_packets(channel, 1);
}

/// Публикует несколько настоящих потерь одним обращением к sink.
///
/// Нужен для close-timeout: вся очередь, которая уже не может быть
/// переинжектирована, учитывается одним вызовом, а не молча очищается.
fn count_lost_packets(channel: &Channel, count: u64) {
    if count == 0 {
        return;
    }
    let Some(metrics) = &channel.metrics else {
        return;
    };
    // Метрики — внешний порт: паника sinks не должна разворачивать recv/close
    // и оставлять мьютекс состояния отравленным на середине учёта пакета.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        metrics.increment(ADAPTER_QUEUE_DROP_METRIC, count);
    }));
}

/// Учитывает результат `WinDivertRecv`, уже удерживая мьютекс состояния.
///
/// Пакет, успешно вернувшийся во время закрытия, кладётся в `pending`, а не
/// отбрасывается: `finish_close` переинжектирует его после возврата из FFI.
#[cfg_attr(not(test), allow(dead_code))]
fn absorb_recv(
    channel: &mut Channel,
    received: Result<(usize, Address), u32>,
    buffer: &[u8],
    drained: &mut usize,
) -> Absorbed {
    let (len, address) = match received {
        Ok(packet) => packet,
        Err(code) => {
            if channel.closed || channel.closing || channel.close_failed {
                // Штатное завершение: WinDivertShutdown разбудил recv или
                // закрытие уже сдалось по таймауту. FALSE здесь — не ошибка
                // драйвера, а сигнал довершить закрытие без лишнего счёта.
                return Absorbed::Done(Ok(None));
            }
            channel.stats.errors += 1;
            if channel.recv_watchdog.feed(false) {
                // Это поток recv: FFI уже вернулся, барьер не нужен.
                close_channel(channel, false);
            }
            return Absorbed::Done(Err(DivertError::Recv { code }));
        }
    };

    channel.recv_watchdog.feed(true);
    channel.stats.captured += 1;
    let len = len.min(buffer.len());
    let packet = PacketRecord::new(&buffer[..len], addr::to_packet_addr(&address));

    if channel.closed {
        // Драйвер успел вернуть пакет уже после закрытия handle: вернуть его
        // в сеть нечем, но потеря не должна остаться незамеченной.
        channel.stats.lost_after_close += 1;
        count_lost_packet(channel);
        return Absorbed::Done(Ok(None));
    }
    if channel.closing || channel.close_failed {
        // close уже начался или сдался по таймауту и ждёт именно этого
        // возврата из FFI: пакет кладётся в очередь, чтобы закрытие
        // довершилось и вернуло его в сеть, а не потеряло молча.
        channel.pending.push_back(packet);
        return Absorbed::Done(Ok(None));
    }

    absorb_packet(channel, packet, drained)
}

fn absorb_packet(channel: &mut Channel, packet: PacketRecord, drained: &mut usize) -> Absorbed {
    let direct =
        channel.pending.len() >= channel.capacity || packet.addr.impostor || packet.addr.loopback;

    if !direct {
        // Inbound TCP 80/443 reaches the pipeline only as handshake evidence.
        // The pipeline forwards the same bytes direct on this turn, so observer
        // work cannot gate reinjection. The clone in pending is loss tracking,
        // not an observation queue: it is removed by the exact-match send and
        // is reinjected if close happens while the packet is still in flight.
        // Overflow and impostor/loopback packets stay on the immediate
        // adapter-direct path above, even when they arrive inbound. Outbound and
        // inbound share this path; direction only changes the send address.
        channel.pending.push_back(packet.clone());
        return Absorbed::Done(Ok(Some(packet)));
    }

    // Пакет уже изъят из обычного пути, поэтому вернуть его нужно немедленно.
    // Только успешная отправка считается direct-доставкой. Если драйвер
    // отклонил direct-отправку, исправить это нечем, но потеря не должна
    // остаться незамеченной: она попадает в stats и в opt-in
    // adapter.queue_drops. Успешный overflow-direct потерей не считается.
    // Пакет не изменялся — передаём passthrough=true без пересчёта чексумм.
    let result = send_parts_one_with_mode(channel, &packet.bytes, &packet.addr, true);
    if result.is_ok() {
        channel.stats.direct += 1;
    } else {
        channel.stats.lost_after_close += 1;
        count_lost_packet(channel);
    }
    if record_send_result(channel, &result) {
        // Сторож сработал на direct-отправке в потоке recv: FFI уже вернулся,
        // поэтому закрытие идёт на месте, без общего барьера (он бы ждал сам
        // себя).
        close_channel(channel, false);
    }

    *drained += 1;
    if *drained >= MAX_DIRECT_DRAIN {
        return Absorbed::Done(Err(DivertError::Overloaded));
    }
    Absorbed::Again
}

/// Выполняет батчевый `WinDivertRecvEx` без мьютекса состояния.
fn receive_batch_ffi(
    ffi: WinDivertBinding,
    recv_ex: WinDivertRecvExFn,
    handle: Handle,
    buffer: &mut [u8],
    addrs: &mut [Address],
) -> Result<Vec<PacketRecord>, u32> {
    let mut recv_len: u32 = 0;
    let buffer_len = u32::try_from(buffer.len()).map_err(|_| NO_WIN32_CODE)?;
    let mut addr_len = u32::try_from(std::mem::size_of_val(addrs)).map_err(|_| NO_WIN32_CODE)?;

    // SAFETY: buffer and addrs are valid writable slices for the duration of the call.
    // Overlapped is null (synchronous batch recv).
    let ok = unsafe {
        recv_ex(
            handle,
            buffer.as_mut_ptr().cast(),
            buffer_len,
            &mut recv_len,
            0,
            addrs.as_mut_ptr(),
            &mut addr_len,
            std::ptr::null_mut(),
        )
    };
    if ok != binding::TRUE {
        return Err(last_error(ffi));
    }
    let bytes_len = (recv_len as usize).min(buffer.len());
    let addr_count = (addr_len as usize / std::mem::size_of::<Address>()).min(addrs.len());
    Ok(split_recv_ex_batch(
        &buffer[..bytes_len],
        &addrs[..addr_count],
    ))
}

fn split_recv_ex_batch(buf: &[u8], addrs: &[Address]) -> Vec<PacketRecord> {
    let mut out = Vec::with_capacity(addrs.len());
    let mut offset = 0usize;
    for (idx, addr) in addrs.iter().enumerate() {
        if offset >= buf.len() {
            break;
        }
        let version = buf[offset] >> 4;
        let pkt_len = match version {
            4 if offset + 4 <= buf.len() => {
                u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize
            }
            6 if offset + 6 <= buf.len() => {
                40 + u16::from_be_bytes([buf[offset + 4], buf[offset + 5]]) as usize
            }
            _ => 0,
        };
        let slice_len = if pkt_len > 0 && offset + pkt_len <= buf.len() {
            pkt_len
        } else if idx + 1 == addrs.len() {
            buf.len() - offset
        } else {
            break;
        };
        out.push(PacketRecord::new(
            &buf[offset..offset + slice_len],
            addr::to_packet_addr(addr),
        ));
        offset += slice_len;
    }
    out
}

/// Выполняет один блокирующий `WinDivertRecv` без мьютекса состояния.
///
/// Возвращает код `GetLastError`, если драйвер вернул FALSE. Вызывающий
/// сам решает, была это ошибка или штатное завершение после
/// `WinDivertShutdown`.
fn receive_ffi(
    ffi: WinDivertBinding,
    handle: Handle,
    buffer: &mut [u8],
) -> Result<(usize, Address), u32> {
    let mut address = Address::default();
    let mut recv_len: u32 = 0;
    let buffer_len = u32::try_from(buffer.len()).map_err(|_| NO_WIN32_CODE)?;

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
        // Код читается сразу: close в пути очистки перезаписал бы его.
        return Err(last_error(ffi));
    }
    Ok((recv_len as usize, address))
}

/// Отправляет один пакет без учёта ошибок и очереди.
///
/// При `passthrough == true` (немодифицированный пакет, вернувшийся из
/// `pending`, direct-path или `finish_close`) флаги чексумм берутся из
/// исходного `PacketAddr` без разбора заголовков в Rust.
fn transmit_with_mode(
    channel: &Channel,
    bytes: &[u8],
    addr: &PacketAddr,
    passthrough: bool,
) -> Result<(), DivertError> {
    if channel.handle == 0 {
        return Err(DivertError::Closed);
    }

    let len = u32::try_from(bytes.len()).map_err(|_| DivertError::Send {
        code: NO_WIN32_CODE,
    })?;
    // Флаги описывают именно эти байты: для passthrough сохраняем исходные
    // флаги захвата без пересчёта в Rust; для изменённых/синтетических —
    // проверяем байты.
    let checksums = if passthrough {
        checksum::ChecksumState {
            ip: addr.ip_checksum,
            tcp: addr.tcp_checksum,
        }
    } else {
        checksum::inspect(bytes)
    };
    let address = addr::from_packet_addr(addr, checksums);
    let mut send_len: u32 = 0;

    // SAFETY: bytes доступны только для чтения на len байт, address — валидный
    // указатель на Address, send_len — валидный out-указатель; handle открыт.
    let ok = unsafe {
        (channel.ffi.send)(
            channel.handle as Handle,
            bytes.as_ptr().cast(),
            len,
            &mut send_len,
            &address,
        )
    };

    if ok == binding::TRUE {
        Ok(())
    } else {
        // Код читается сразу: следующий send, shutdown или close
        // перезаписал бы его.
        Err(DivertError::Send {
            code: last_error(channel.ffi),
        })
    }
}

fn send_one(channel: &mut Channel, packet: &PacketRecord) -> Result<(), DivertError> {
    let passthrough = is_unmodified_passthrough(channel, packet);
    let result = send_parts_one_with_mode(channel, &packet.bytes, &packet.addr, passthrough);
    if result.is_ok() {
        forget_pending(channel, packet);
    }
    result
}

/// Отправляет заимствованные байты, не трогая очередь in-flight.
///
/// Мгновенный inject отправляет синтетический пакет, которого нет в очереди.
/// Снимать захват здесь не нужно: impostor-метка не совпадает с оригиналом ни
/// по байтам, ни по `same_capture`, который сравнивает и флаг. Именно метка —
/// защита; синтетический пакет без неё должен идти через `send`.
/// Статистика ведётся по попыткам, сторож учитывает итог операции у вызывающего.
fn send_parts_one(
    channel: &mut Channel,
    bytes: &[u8],
    addr: &PacketAddr,
) -> Result<(), DivertError> {
    send_parts_one_with_mode(channel, bytes, addr, false)
}

fn send_parts_one_with_mode(
    channel: &mut Channel,
    bytes: &[u8],
    addr: &PacketAddr,
    passthrough: bool,
) -> Result<(), DivertError> {
    if channel.closed || channel.closing || channel.close_failed {
        return Err(DivertError::Closed);
    }

    match transmit_with_mode(channel, bytes, addr, passthrough) {
        Ok(()) => {
            channel.stats.sent += 1;
            Ok(())
        }
        Err(error) => {
            channel.stats.errors += 1;
            Err(error)
        }
    }
}

/// Возвращает запрос закрытия только по результату завершённой операции.
fn record_send_result(channel: &mut Channel, result: &Result<(), DivertError>) -> bool {
    match result {
        Ok(()) => channel.send_watchdog.feed(true),
        Err(DivertError::Send { .. }) => channel.send_watchdog.feed(false),
        Err(_) => false,
    }
}

/// Убирает из очереди пакет, который только что ушёл в сеть.
///
/// Сначала ищется точное совпадение, затем — пакет того же захвата: стратегия
/// заменяет байты, но сохраняет метаданные, а синтетические пакеты не должны
/// снимать с очереди чужой захват. Поэтому `same_capture` требует ещё и
/// совпадения impostor-метки: fake TLS отправляет impostor-пакет с тем же
/// адресом захвата, и он не является возвратом исходного пакета.
///
/// # Несколько outputs одной стратегии
///
/// Очередь помнит ровно один захват, поэтому снять его может только первый
/// успешный **реальный** output (без impostor-метки). Второй и последующие
/// реальные outputs находят очередь пустой и ничего не меняют; impostor
/// outputs не снимают захват никогда. Если часть outputs не дошла, это
/// отдельный уровень учёта: pipeline сообщает `SinkDelivery::Partial` с
/// числом доставленных реальных пакетов, а адаптер не пытается восстановить
/// уже снятый захват и не считает частичную доставку успешной.
fn is_unmodified_passthrough(channel: &Channel, packet: &PacketRecord) -> bool {
    if packet.addr.impostor {
        return false;
    }
    let matches_entry = |entry: &PacketRecord| {
        (Arc::ptr_eq(&entry.bytes, &packet.bytes) || entry.bytes == packet.bytes)
            && entry.addr == packet.addr
    };
    if let Some(front) = channel.pending.front() {
        if same_capture(&front.addr, &packet.addr) {
            return matches_entry(front);
        }
    }
    channel
        .pending
        .iter()
        .find(|pending| same_capture(&pending.addr, &packet.addr))
        .is_some_and(matches_entry)
}

fn forget_pending(channel: &mut Channel, packet: &PacketRecord) {
    if packet.addr.impostor {
        return;
    }
    if channel
        .pending
        .front()
        .is_some_and(|front| same_capture(&front.addr, &packet.addr))
    {
        channel.pending.pop_front();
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

/// Возвращает `true`, если два пакета описывают один и тот же захват.
///
/// Байты могут отличаться: стратегия переписала пакет, сохранив метаданные.
/// Impostor-метка обязательна: синтетический fake делит с захватом время,
/// индексы и направление, но исходным пакетом не является — иначе первый
/// успешный send fake снял бы оригинал с очереди и close не переинжектировал
/// бы его.
fn same_capture(left: &PacketAddr, right: &PacketAddr) -> bool {
    left.timestamp != 0
        && left.timestamp == right.timestamp
        && left.if_idx == right.if_idx
        && left.sub_if_idx == right.sub_if_idx
        && left.direction == right.direction
        && left.impostor == right.impostor
}

/// Начинает закрытие из пути ошибки, уже удерживая мьютекс состояния.
///
/// Возвращает `true`, если именно этот вызов закрыл handle. Порядок обычный:
/// переинжекция очереди → shutdown(RECV) → close.
fn close_channel(channel: &mut Channel, already_shut_down: bool) -> bool {
    if channel.closed || channel.closing || channel.close_failed {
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
    let staged = std::mem::take(&mut channel.staged_batch);
    for packet in std::mem::take(&mut channel.pending)
        .into_iter()
        .chain(staged)
    {
        if transmit_with_mode(channel, &packet.bytes, &packet.addr, true).is_ok() {
            channel.stats.reinjected_on_close += 1;
        } else {
            channel.stats.errors += 1;
            channel.stats.lost_after_close += 1;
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
        if unsafe { (ffi.shutdown)(handle, binding::shutdown::RECV) } != binding::TRUE {
            // Recv мог не проснуться: это диагностируется, а не игнорируется.
            channel.stats.shutdown_failures += 1;
        }
    }
    // SAFETY: закрываем один раз. Обнуляем поле только при подтверждённом успехе.
    if unsafe { (ffi.close)(handle) } == binding::TRUE {
        channel.handle = 0;
    } else {
        channel.sticky_close_failure.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    //! Точечные тесты веток, недостижимых через публичный API.

    use super::*;

    // Таблица функций, которую эти тесты не вызывают: absorb_recv для
    // закрытого handle возвращается до любого обращения к драйверу.
    extern "C" fn unused_open(
        _filter: *const std::ffi::c_char,
        _layer: binding::Layer,
        _priority: i16,
        _flags: u64,
    ) -> Handle {
        std::ptr::null_mut()
    }

    extern "C" fn unused_recv(
        _handle: Handle,
        _packet: *mut std::ffi::c_void,
        _packet_len: u32,
        _recv_len: *mut u32,
        _addr: *mut Address,
    ) -> binding::Bool {
        binding::FALSE
    }

    extern "C" fn unused_send(
        _handle: Handle,
        _packet: *const std::ffi::c_void,
        _packet_len: u32,
        _send_len: *mut u32,
        _addr: *const Address,
    ) -> binding::Bool {
        binding::FALSE
    }

    extern "C" fn unused_shutdown(_handle: Handle, _how: binding::Shutdown) -> binding::Bool {
        binding::FALSE
    }

    extern "C" fn unused_close(_handle: Handle) -> binding::Bool {
        binding::FALSE
    }

    extern "C" fn unused_set_param(_handle: Handle, _param: Param, _value: u64) -> binding::Bool {
        binding::FALSE
    }

    extern "C" fn unused_get_param(
        _handle: Handle,
        _param: Param,
        _value: *mut u64,
    ) -> binding::Bool {
        binding::FALSE
    }

    extern "system" fn unused_last_error() -> u32 {
        0
    }

    fn unused_binding() -> WinDivertBinding {
        WinDivertBinding::new(
            unused_open,
            unused_recv,
            unused_send,
            unused_shutdown,
            unused_close,
            unused_set_param,
            unused_get_param,
            unused_last_error,
        )
    }

    use std::sync::atomic::{AtomicU64, Ordering};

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

    /// Канал без драйвера: handle освобождён, очередь пуста, метрик нет.
    fn closed_channel(closed: bool, close_failed: bool) -> Channel {
        channel_with(None, closed, close_failed)
    }

    /// Канал без драйвера с opt-in приёмником потерь.
    fn channel_with(
        metrics: Option<Arc<dyn Metrics + Send + Sync>>,
        closed: bool,
        close_failed: bool,
    ) -> Channel {
        Channel {
            ffi: unused_binding(),
            handle: 0,
            closed,
            closing: false,
            recv_in_flight: false,
            close_failed,
            sticky_close_failure: Arc::new(AtomicBool::new(false)),
            capacity: 1,
            pending: VecDeque::new(),
            staged_batch: VecDeque::new(),
            recv_watchdog: Watchdog::default(),
            send_watchdog: Watchdog::default(),
            stats: AdapterStats::default(),
            metrics,
        }
    }

    #[test]
    fn packet_returned_after_close_is_counted_not_silently_dropped() {
        let mut channel = closed_channel(true, false);
        let buffer = vec![0u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(channel.stats.captured, 1);
        assert_eq!(channel.stats.lost_after_close, 1);
        assert_eq!(drained, 0);
        assert!(channel.pending.is_empty());
    }

    #[test]
    fn packet_returned_after_a_failed_close_waits_for_the_completion() {
        let mut channel = closed_channel(false, true);
        let buffer = vec![0u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(
            channel.pending.len(),
            1,
            "the late packet is queued for the completion, not lost"
        );
        assert_eq!(channel.stats.lost_after_close, 0);
    }

    #[test]
    fn a_packet_returned_by_ffi_after_close_counts_one_queue_drop() {
        // close не может завершиться, пока recv в полёте, поэтому защитная
        // ветка закрытого handle проверяется напрямую.
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), true, false);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(channel.stats.captured, 1);
        assert_eq!(channel.stats.lost_after_close, 1);
        assert_eq!(counter.queue_drops(), 1);
    }

    #[test]
    fn recovery_detects_failed_native_close_during_open_rollback() {
        extern "C" fn mock_open(
            _: *const std::ffi::c_char,
            _: binding::Layer,
            _: i16,
            _: u64,
        ) -> Handle {
            std::ptr::dangling_mut()
        }

        let ffi = WinDivertBinding {
            open: mock_open,
            ..unused_binding()
        };
        // The mock rejects GetParam and then rejects the rollback close.
        let error = open_channel(ffi, "true", &ServiceConfig::default(), None)
            .err()
            .unwrap();
        assert_eq!(error, DivertError::CloseFailed);
    }

    #[test]
    fn a_failed_native_close_blocks_reopening_even_after_a_watchdog_close() {
        for watchdog in [false, true] {
            let mut channel = closed_channel(false, false);
            channel.handle = 1;
            let shared = Shared::new(channel);
            if watchdog {
                close_channel(&mut shared.lock(), false);
            }
            assert_eq!(shared.close_shared(), CloseOutcome::Failed);
            assert!(shared.close_failed_sticky());
            assert_eq!(shared.close_shared(), CloseOutcome::Failed);
        }
    }

    #[test]
    fn a_failed_pending_reinject_on_close_counts_one_queue_drop() {
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), false, false);
        channel.capacity = 4;
        channel
            .pending
            .push_back(PacketRecord::new(vec![0x45; 20], PacketAddr::outbound()));

        // handle 0: transmit возвращает Closed, очередь вернуть нечем.
        finish_close(&mut channel, true);

        assert!(channel.closed);
        assert!(channel.pending.is_empty());
        assert_eq!(channel.stats.reinjected_on_close, 0);
        assert_eq!(channel.stats.lost_after_close, 1);
        assert_eq!(counter.queue_drops(), 1);
    }

    #[test]
    fn a_close_timeout_counts_every_pending_packet_as_a_queue_drop() {
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        let mut channel = channel_with(Some(metrics), false, false);
        // A recv that never leaves the driver: close gives up after the
        // fail-open budget while the pending queue is still unreturned.
        channel.recv_in_flight = true;
        for _ in 0..3 {
            channel
                .pending
                .push_back(PacketRecord::new(vec![0x45; 20], PacketAddr::outbound()));
        }
        let shared = Shared::new(channel);

        let started = Instant::now();
        assert_eq!(shared.close_shared(), CloseOutcome::Failed);
        assert!(
            started.elapsed() >= CLOSE_WAIT_TIMEOUT,
            "close must exhaust the fail-open budget before giving up"
        );

        let channel = shared.lock();
        assert_eq!(channel.stats.lost_after_close, 3);
        assert_eq!(channel.stats.close_timeouts, 1);
        assert_eq!(
            counter.queue_drops(),
            3,
            "every pending packet lost to the close timeout is a real loss"
        );
        assert!(channel.pending.is_empty(), "the lost queue is not retained");
    }

    #[test]
    fn an_overflow_direct_without_a_live_handle_is_counted_as_a_loss() {
        let counter = Arc::new(CountingMetrics::default());
        let metrics: Arc<dyn Metrics + Send + Sync> = counter.clone();
        // handle 0 makes the direct send fail: the packet is already out of the
        // driver path, so the failure is a real loss, not a silent drop.
        let mut channel = channel_with(Some(metrics), false, false);
        channel.capacity = 1;
        channel
            .pending
            .push_back(PacketRecord::new(vec![0x45; 20], PacketAddr::outbound()));
        let buffer = vec![0x46u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Again));
        assert_eq!(channel.stats.direct, 0);
        assert_eq!(channel.stats.lost_after_close, 1);
        assert_eq!(
            counter.queue_drops(),
            1,
            "a failed overflow-direct send is not a successful reinjection"
        );
    }

    #[test]
    fn without_metrics_a_lost_packet_stays_silent() {
        let mut channel = channel_with(None, true, false);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(matches!(absorbed, Absorbed::Done(Ok(None))));
        assert_eq!(channel.stats.captured, 1);
        assert_eq!(channel.stats.lost_after_close, 1);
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
        let mut channel = channel_with(Some(metrics), true, false);
        let buffer = vec![0x45u8; 20];
        let mut drained = 0;

        let absorbed = absorb_recv(
            &mut channel,
            Ok((20, Address::default())),
            &buffer,
            &mut drained,
        );

        assert!(
            matches!(absorbed, Absorbed::Done(Ok(None))),
            "a metric panic must not change the recv result"
        );
        assert_eq!(channel.stats.captured, 1);
        assert_eq!(channel.stats.lost_after_close, 1);
    }

    #[test]
    fn queue_settings_limit_receive_slots_without_a_wait_deadline() {
        extern "C" fn open(
            _: *const std::ffi::c_char,
            _: binding::Layer,
            _: i16,
            _: u64,
        ) -> Handle {
            std::ptr::dangling_mut::<u8>().cast()
        }

        extern "C" fn get_version(_: Handle, param: Param, value: *mut u64) -> binding::Bool {
            let version = match param {
                binding::param::VERSION_MAJOR => SUPPORTED_VERSION_MAJOR,
                binding::param::VERSION_MINOR => SUPPORTED_VERSION_MINOR,
                _ => return binding::FALSE,
            };
            // SAFETY: get_param supplies a writable u64 for this synchronous call.
            unsafe { *value = version };
            binding::TRUE
        }

        extern "C" fn set(_: Handle, _: Param, _: u64) -> binding::Bool {
            binding::TRUE
        }

        let mut ffi = unused_binding();
        ffi.open = open;
        ffi.get_param = get_version;
        ffi.set_param = set;
        let mut config = ServiceConfig::default();
        config.queue.capacity = 4096;
        for (requested, expected) in [(1, 1), (64, 64), (65, 64)] {
            config.queue.batch_size = requested;
            for wait in [0, 1, 2000, 20_000] {
                config.queue.max_wait_micros = wait;
                let source = WindowsPacketSource::open(ffi, &config).unwrap();
                assert_eq!(source.addrs.len(), if wait == 0 { 1 } else { expected });
            }
        }
    }

    #[test]
    fn split_recv_ex_batch_separates_ipv4_and_ipv6_packets() {
        let mut buf = Vec::new();
        // IPv4 packet of total length 24
        let mut ipv4 = vec![0x45u8; 24];
        ipv4[2] = 0;
        ipv4[3] = 24;
        buf.extend_from_slice(&ipv4);
        // IPv6 packet of payload length 8 -> total 48 bytes
        let mut ipv6 = vec![0x60u8; 48];
        ipv6[4] = 0;
        ipv6[5] = 8;
        buf.extend_from_slice(&ipv6);

        let addr4 = Address {
            timestamp: 101,
            ..Default::default()
        };
        let addr6 = Address {
            timestamp: 202,
            flags: binding::address_flag::IPV6,
            ..Default::default()
        };

        let packets = split_recv_ex_batch(&buf, &[addr4, addr6]);
        assert_eq!(packets.len(), 2);
        assert_eq!(*packets[0].bytes, ipv4);
        assert_eq!(packets[0].addr.timestamp, 101);
        assert_eq!(*packets[1].bytes, ipv6);
        assert_eq!(packets[1].addr.timestamp, 202);
        assert!(packets[1].addr.ipv6);
    }

    #[test]
    fn forget_pending_removes_matching_capture_without_dropping_others() {
        let mut channel = closed_channel(false, false);
        let p1 = PacketRecord::new(vec![0x45; 20], PacketAddr::outbound().with_timestamp(1));
        let p2 = PacketRecord::new(vec![0x45; 24], PacketAddr::outbound().with_timestamp(2));
        let p3 = PacketRecord::new(vec![0x45; 28], PacketAddr::outbound().with_timestamp(3));
        channel.pending.push_back(p1.clone());
        channel.pending.push_back(p2.clone());
        channel.pending.push_back(p3.clone());

        assert!(is_unmodified_passthrough(&channel, &p1));
        let mut modified_p2 = p2.clone();
        Arc::make_mut(&mut modified_p2.bytes)[0] = 0x46;
        assert!(!is_unmodified_passthrough(&channel, &modified_p2));

        // Non-front removal
        forget_pending(&mut channel, &modified_p2);
        assert_eq!(channel.pending.len(), 2);
        assert_eq!(channel.pending[0].addr.timestamp, 1);
        assert_eq!(channel.pending[1].addr.timestamp, 3);

        // Front O(1) removal
        forget_pending(&mut channel, &p1);
        assert_eq!(channel.pending.len(), 1);
        assert_eq!(channel.pending[0].addr.timestamp, 3);
    }
}
