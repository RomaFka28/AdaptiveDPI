//! Mock-FFI тесты адаптера WinDivert.
//!
//! Реальный драйвер не загружается: `WindowsPacketSource::open` получает
//! таблицу функций, собранную из mock'ов. Mock'и пишут журнал вызовов в
//! статическое состояние и внедряют ошибки только по явным флагам плана.
//!
//! `unsafe` разрешён в этом файле потому, что mock обязан писать через
//! C-указатели ровно так же, как это делает WinDivert. Каждый блок помечен
//! SAFETY-комментарием; ни один тест не вызывает настоящий WinDivert.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use adpi_config::ServiceConfig;
use adpi_core::{Metrics, PacketSink, PacketSource};
use adpi_model::{PacketDirection, PacketRecord};
use adpi_packet::{fix_ipv4_checksum, fix_tcp_checksum};
use adpi_win::binding::{self, Address, AddressBody, Bool, DataNetwork, Handle, Layer, Param};
use adpi_win::divert::{DivertError, WinDivertBinding, WindowsPacketSource};
use adpi_win::filter::build_filter;

/// Значение handle, которое возвращает mock: не null и не INVALID_HANDLE_VALUE.
const MOCK_HANDLE: usize = 0x1000;

/// Один вызов, который адаптер сделал в mock-таблицу функций.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    /// Открытие handle.
    Open {
        /// Слой WinDivert.
        layer: Layer,
        /// Приоритет handle.
        priority: i16,
        /// Флаги открытия.
        flags: u64,
        /// ANSI-фильтр, переданный в WinDivertOpen.
        filter: String,
    },
    /// Чтение параметра handle.
    GetParam(Param),
    /// Запись параметра handle.
    SetParam {
        /// Параметр.
        param: Param,
        /// Значение.
        value: u64,
    },
    /// Попытка чтения пакета.
    Recv,
    /// Попытка отправки пакета.
    Send {
        /// Байты пакета.
        bytes: Vec<u8>,
        /// Флаг Outbound в адресе.
        outbound: bool,
        /// Флаг Impostor в адресе.
        impostor: bool,
        /// Флаг IPChecksum в адресе.
        ip_checksum: bool,
        /// Флаг TCPChecksum в адресе.
        tcp_checksum: bool,
    },
    /// Остановка handle.
    Shutdown(i32),
    /// Закрытие handle.
    Close,
}

/// План ответов mock'а.
#[derive(Clone)]
struct Plan {
    /// Значение handle при успешном open.
    handle: usize,
    /// `WinDivertOpen` возвращает ошибку.
    open_fails: bool,
    /// Пара (major, minor), которую сообщает `WinDivertGetParam`.
    version: (u64, u64),
    /// `WinDivertGetParam` возвращает FALSE.
    version_fails: bool,
    /// `WinDivertSetParam` возвращает FALSE.
    set_param_fails: bool,
    /// Пакеты, которые вернёт `WinDivertRecv`.
    recv_queue: VecDeque<(Vec<u8>, Address)>,
    /// Сколько ближайших recv завершатся ошибкой.
    recv_failures: u32,
    /// Сколько ближайших send завершатся ошибкой.
    send_failures: u32,
    /// Все recv завершаются ошибкой.
    fail_recv_forever: bool,
    /// Все send завершаются ошибкой.
    fail_send_forever: bool,
}

impl Plan {
    const fn new() -> Self {
        Self {
            handle: MOCK_HANDLE,
            open_fails: false,
            version: (2, 2),
            version_fails: false,
            set_param_fails: false,
            recv_queue: VecDeque::new(),
            recv_failures: 0,
            send_failures: 0,
            fail_recv_forever: false,
            fail_send_forever: false,
        }
    }
}

/// Общее состояние mock'а.
struct Mock {
    /// Журнал вызовов в порядке выполнения.
    events: Vec<Event>,
    /// План ответов.
    plan: Plan,
}

static MOCK: Mutex<Mock> = Mutex::new(Mock {
    events: Vec::new(),
    plan: Plan::new(),
});

/// Тесты делят одно состояние mock'а, поэтому выполняются по одному.
static SERIAL: Mutex<()> = Mutex::new(());

fn mock() -> MutexGuard<'static, Mock> {
    MOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Сбрасывает журнал и план и удерживает тестовый мьютекс до конца теста.
fn reset() -> MutexGuard<'static, ()> {
    let serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = mock();
    state.events.clear();
    state.plan = Plan::new();
    serial
}

extern "C" fn mock_open(filter: *const c_char, layer: Layer, priority: i16, flags: u64) -> Handle {
    // SAFETY: WinDivertOpen получает NUL-терминированную ANSI-строку фильтра.
    let filter = if filter.is_null() {
        String::new()
    } else {
        unsafe { std::ffi::CStr::from_ptr(filter) }
            .to_string_lossy()
            .into_owned()
    };
    let mut state = mock();
    state.events.push(Event::Open {
        layer,
        priority,
        flags,
        filter,
    });
    if state.plan.open_fails {
        return usize::MAX as Handle;
    }
    state.plan.handle as Handle
}

extern "C" fn mock_recv(
    _handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut Address,
) -> Bool {
    let mut state = mock();
    state.events.push(Event::Recv);
    if state.plan.fail_recv_forever {
        return binding::FALSE;
    }
    if state.plan.recv_failures > 0 {
        state.plan.recv_failures -= 1;
        return binding::FALSE;
    }
    let Some((bytes, address)) = state.plan.recv_queue.pop_front() else {
        return binding::FALSE;
    };
    if bytes.len() > packet_len as usize {
        return binding::FALSE;
    }
    // SAFETY: адаптер передал буфер длиной не меньше bytes.len() и валидные
    // out-указатели recv_len и addr; они живут до возврата из вызова.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), packet.cast::<u8>(), bytes.len());
        *recv_len = bytes.len() as u32;
        *addr = address;
    }
    binding::TRUE
}

extern "C" fn mock_send(
    _handle: Handle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const Address,
) -> Bool {
    // SAFETY: адаптер передал буфер ровно на packet_len байт и валидный адрес.
    let bytes =
        unsafe { std::slice::from_raw_parts(packet.cast::<u8>(), packet_len as usize) }.to_vec();
    // SAFETY: адаптер передал валидный указатель на Address.
    let address = unsafe { *addr };

    let mut state = mock();
    state.events.push(Event::Send {
        bytes,
        outbound: address.outbound(),
        impostor: address.impostor(),
        ip_checksum: address.ip_checksum(),
        tcp_checksum: address.tcp_checksum(),
    });
    if state.plan.fail_send_forever {
        return binding::FALSE;
    }
    if state.plan.send_failures > 0 {
        state.plan.send_failures -= 1;
        return binding::FALSE;
    }
    // SAFETY: адаптер передал валидный out-указатель send_len.
    unsafe {
        *send_len = packet_len;
    }
    binding::TRUE
}

extern "C" fn mock_shutdown(_handle: Handle, how: i32) -> Bool {
    mock().events.push(Event::Shutdown(how));
    binding::TRUE
}

extern "C" fn mock_close(_handle: Handle) -> Bool {
    mock().events.push(Event::Close);
    binding::TRUE
}

extern "C" fn mock_set_param(_handle: Handle, param: Param, value: u64) -> Bool {
    let mut state = mock();
    state.events.push(Event::SetParam { param, value });
    if state.plan.set_param_fails {
        binding::FALSE
    } else {
        binding::TRUE
    }
}

extern "C" fn mock_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let mut state = mock();
    state.events.push(Event::GetParam(param));
    if state.plan.version_fails {
        return binding::FALSE;
    }
    let version = match param {
        binding::param::VERSION_MAJOR => state.plan.version.0,
        binding::param::VERSION_MINOR => state.plan.version.1,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn mock_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        mock_open,
        mock_recv,
        mock_send,
        mock_shutdown,
        mock_close,
        mock_set_param,
        mock_get_param,
    )
}

/// Собирает валидный IPv4/TCP пакет с корректными контрольными суммами.
fn tcp_packet(dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[1] = 0;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    bytes[6] = 0x40;
    bytes[8] = 64;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&[192, 168, 0, 2]);
    bytes[16..20].copy_from_slice(&[93, 184, 216, 34]);
    bytes[20..22].copy_from_slice(&50_000u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
    bytes[24..28].copy_from_slice(&1u32.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = 0x18;
    bytes[34..36].copy_from_slice(&65_535u16.to_be_bytes());
    bytes[40..].copy_from_slice(payload);
    fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
    fix_tcp_checksum(&mut bytes).expect("TCP checksum");
    bytes
}

/// Адрес захваченного пакета: сетевой слой, исходящий.
fn capture_address(timestamp: i64, extra_flags: u32) -> Address {
    Address {
        timestamp,
        flags: binding::address_flag::OUTBOUND | extra_flags,
        reserved2: 0,
        body: AddressBody {
            network: DataNetwork {
                if_idx: 7,
                sub_if_idx: 0,
            },
        },
    }
}

fn sends(events: &[Event]) -> Vec<Event> {
    events
        .iter()
        .filter(|event| matches!(event, Event::Send { .. }))
        .cloned()
        .collect()
}

#[test]
fn open_configures_handle_then_recv_send_and_idempotent_close() {
    let _serial = reset();
    let packet = tcp_packet(443, b"\x16\x03\x01");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((packet.clone(), capture_address(11, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    assert!(source.is_open());
    assert_eq!(source.filter(), build_filter(&config));

    {
        let state = mock();
        assert_eq!(
            state.events,
            vec![
                Event::Open {
                    layer: binding::layer::NETWORK,
                    priority: 0,
                    flags: 0,
                    filter: build_filter(&config),
                },
                Event::GetParam(binding::param::VERSION_MAJOR),
                Event::GetParam(binding::param::VERSION_MINOR),
                Event::SetParam {
                    param: binding::param::QUEUE_LENGTH,
                    value: u64::from(config.queue.capacity),
                },
                Event::SetParam {
                    param: binding::param::QUEUE_TIME,
                    value: 2_000,
                },
            ]
        );
    }

    let captured = PacketSource::recv(&mut source)
        .expect("recv")
        .expect("one packet");
    assert_eq!(captured.bytes, packet);
    assert_eq!(captured.addr.direction, PacketDirection::Outbound);
    assert_eq!(captured.addr.if_idx, 7);
    assert_eq!(captured.addr.timestamp, 11);

    let mut sink = source.sink();
    PacketSink::send(&mut sink, &captured).expect("send");

    {
        let state = mock();
        let sends = sends(&state.events);
        assert_eq!(sends.len(), 1);
        assert_eq!(
            sends[0],
            Event::Send {
                bytes: packet.clone(),
                outbound: true,
                impostor: false,
                ip_checksum: true,
                tcp_checksum: true,
            }
        );
        let recv_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Recv))
            .expect("recv");
        let send_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Send { .. }))
            .expect("send");
        assert!(recv_pos < send_pos, "recv must happen before send");
    }

    source.close();
    source.close();

    {
        let state = mock();
        let closes = state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count();
        let shutdowns: Vec<_> = state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Shutdown(_)))
            .collect();
        assert_eq!(closes, 1, "close is idempotent");
        assert_eq!(shutdowns.len(), 1);
        assert_eq!(shutdowns[0], &Event::Shutdown(binding::shutdown::RECV));
        let shutdown_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Shutdown(_)))
            .expect("shutdown");
        let close_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Close))
            .expect("close");
        assert!(shutdown_pos < close_pos, "shutdown must precede close");
    }

    assert!(!source.is_open());
    assert!(source.recv().expect("recv after close").is_none());
    assert_eq!(sink.send(&captured), Err(DivertError::Closed));
}

#[test]
fn empty_port_list_opens_a_contradiction_filter_instead_of_all_tcp() {
    let _serial = reset();
    let mut config = ServiceConfig::default();
    config.filter.ports = Vec::new();

    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let filter = source.filter().to_owned();

    assert!(
        filter.contains("ip and ipv6"),
        "empty ports must open a contradiction: {filter}"
    );
    assert!(
        !filter.contains("tcp"),
        "empty ports must not widen capture to every TCP port: {filter}"
    );

    let state = mock();
    let passed = state
        .events
        .iter()
        .find_map(|event| match event {
            Event::Open { filter, .. } => Some(filter.clone()),
            _ => None,
        })
        .expect("WinDivertOpen event");
    assert_eq!(
        passed, filter,
        "the driver receives the same contradiction filter the source reports"
    );
}

#[test]
fn impostor_and_loopback_packets_are_reinjected_direct() {
    let _serial = reset();
    let impostor = tcp_packet(443, b"fake");
    let loopback = tcp_packet(80, b"loop");
    let real = tcp_packet(80, b"real");
    {
        let mut state = mock();
        state.plan.recv_queue.push_back((
            impostor.clone(),
            capture_address(1, binding::address_flag::IMPOSTOR),
        ));
        state.plan.recv_queue.push_back((
            loopback.clone(),
            capture_address(2, binding::address_flag::LOOPBACK),
        ));
        state
            .plan
            .recv_queue
            .push_back((real.clone(), capture_address(3, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let packet = source.recv().expect("recv").expect("real packet");
    assert_eq!(packet.bytes, real);

    let stats = source.stats();
    assert_eq!(stats.captured, 3);
    assert_eq!(stats.direct, 2);

    let state = mock();
    let order: Vec<&Event> = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Recv | Event::Send { .. }))
        .collect();
    assert_eq!(order.len(), 5, "recv, send, recv, send, recv");
    assert!(matches!(order[0], Event::Recv));
    assert!(matches!(order[1], Event::Send { impostor: true, .. }));
    assert!(matches!(order[2], Event::Recv));
    assert!(
        matches!(
            order[3],
            Event::Send {
                impostor: false,
                outbound: true,
                ..
            }
        ),
        "loopback packet keeps outbound direction"
    );
    assert!(matches!(order[4], Event::Recv));

    let direct = sends(&state.events);
    match &direct[0] {
        Event::Send { bytes, .. } => assert_eq!(bytes, &impostor),
        _ => unreachable!(),
    }
    match &direct[1] {
        Event::Send { bytes, .. } => assert_eq!(bytes, &loopback),
        _ => unreachable!(),
    }
}

#[test]
fn queue_limit_reinjects_the_overflow_packet_direct() {
    let _serial = reset();
    let first = tcp_packet(443, b"first");
    let second = tcp_packet(443, b"second");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((first.clone(), capture_address(1, 0)));
        state
            .plan
            .recv_queue
            .push_back((second.clone(), capture_address(2, 0)));
    }

    let mut config = ServiceConfig::default();
    config.queue.capacity = 1;
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");

    let held = source.recv().expect("recv").expect("first packet");
    assert_eq!(held.bytes, first);

    // Второй пакет не помещается в очередь in-flight и уходит direct, после
    // чего mock сообщает, что пакетов больше нет.
    assert_eq!(source.recv(), Err(DivertError::Recv));

    let stats = source.stats();
    assert_eq!(stats.captured, 2);
    assert_eq!(stats.direct, 1);

    let state = mock();
    let direct = sends(&state.events);
    assert_eq!(direct.len(), 1);
    match &direct[0] {
        Event::Send { bytes, .. } => assert_eq!(bytes, &second),
        _ => unreachable!(),
    }
}

/// Локальный счётчик для проверки opt-in метрик адаптера.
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
        if metric == adpi_core::metric_names::ADAPTER_QUEUE_DROP_METRIC {
            self.queue_drops.fetch_add(delta, Ordering::Relaxed);
        }
    }

    fn observe(&self, _metric: &str, _value: Duration) {}
}

/// Метрики, которые паникуют на каждом счётчике.
struct PanicMetrics;

impl Metrics for PanicMetrics {
    fn increment(&self, _metric: &str, _delta: u64) {
        panic!("metrics sink must not escape close")
    }

    fn observe(&self, _metric: &str, _value: Duration) {}
}

#[test]
fn overflow_direct_is_not_a_queue_drop_with_opt_in_metrics() {
    let _serial = reset();
    let first = tcp_packet(443, b"first");
    let second = tcp_packet(443, b"second");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((first.clone(), capture_address(1, 0)));
        state
            .plan
            .recv_queue
            .push_back((second.clone(), capture_address(2, 0)));
    }

    let mut config = ServiceConfig::default();
    config.queue.capacity = 1;
    let counter = Arc::new(CountingMetrics::default());
    let mut source =
        WindowsPacketSource::open_with_metrics(mock_binding(), &config, counter.clone())
            .expect("open");

    let held = source.recv().expect("recv").expect("first packet");
    assert_eq!(held.bytes, first);
    assert_eq!(source.recv(), Err(DivertError::Recv));

    assert_eq!(source.stats().direct, 1);
    assert_eq!(
        counter.queue_drops(),
        0,
        "a packet reinjected direct after the queue limit is not lost"
    );
}

#[test]
fn a_panicking_metrics_sink_does_not_break_close_with_a_lost_packet() {
    let _serial = reset();
    let packet = tcp_packet(443, b"lost-on-close");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((packet, capture_address(9, 0)));
        state.plan.fail_send_forever = true;
    }

    let config = ServiceConfig::default();
    let mut source =
        WindowsPacketSource::open_with_metrics(mock_binding(), &config, Arc::new(PanicMetrics))
            .expect("open");
    let _held = source.recv().expect("recv").expect("pending packet");

    // Reinjection on close fails, so the pending packet is a true loss and the
    // metrics sink panics. Close must still finish the handle accounting.
    source.close();

    assert!(!source.is_open());
    assert_eq!(source.stats().reinjected_on_close, 0);
    assert_eq!(source.stats().errors, 1);
    let state = mock();
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count(),
        1,
        "the handle is closed exactly once despite the metric panic"
    );
}

#[test]
fn send_failure_falls_back_to_the_original_packet() {
    let _serial = reset();
    let original = tcp_packet(443, b"hello");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((original.clone(), capture_address(4, 0)));
        state.plan.send_failures = 1;
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");

    let mut modified = captured.clone();
    modified.bytes[40] ^= 0xff;

    let mut sink = source.sink();
    sink.send_with_fallback(&captured, &modified)
        .expect("fallback send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 2, "failed attempt plus original");
    match &attempts[0] {
        Event::Send { bytes, .. } => assert_eq!(bytes, &modified.bytes),
        _ => unreachable!(),
    }
    match &attempts[1] {
        Event::Send { bytes, .. } => assert_eq!(bytes, &original),
        _ => unreachable!(),
    }
    assert_eq!(source.stats().sent, 1);
    assert!(source.is_open(), "one failure must not trip the watchdog");
}

#[test]
fn checksum_flags_describe_the_sent_bytes() {
    let _serial = reset();
    let mut broken = tcp_packet(443, b"payload");
    broken[40] ^= 0xff; // портит TCP-контрольную сумму, но не IPv4-заголовок
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((broken.clone(), capture_address(5, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");
    let mut sink = source.sink();
    sink.send(&captured).expect("send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0],
        Event::Send {
            bytes: broken,
            outbound: true,
            impostor: false,
            ip_checksum: true,
            tcp_checksum: false,
        }
    );
}

#[test]
fn open_failure_is_reported_without_close() {
    let _serial = reset();
    mock().plan.open_fails = true;

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("open must fail");
    assert_eq!(error, DivertError::Open);

    let state = mock();
    assert!(matches!(state.events[0], Event::Open { .. }));
    assert!(
        !state
            .events
            .iter()
            .any(|event| matches!(event, Event::Close)),
        "a handle that was never opened must not be closed"
    );
}

#[test]
fn version_mismatch_closes_the_handle_once() {
    let _serial = reset();
    mock().plan.version = (2, 1);

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("version mismatch");
    assert_eq!(error, DivertError::Version { major: 2, minor: 1 });

    let state = mock();
    let closes = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Close))
        .count();
    assert_eq!(closes, 1);
}

#[test]
fn version_read_failure_is_reported_and_closed() {
    let _serial = reset();
    mock().plan.version_fails = true;

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("version read");
    assert_eq!(error, DivertError::Param(binding::param::VERSION_MAJOR));

    let state = mock();
    assert!(state
        .events
        .iter()
        .any(|event| matches!(event, Event::Close)));
}

#[test]
fn set_param_failure_closes_the_handle() {
    let _serial = reset();
    mock().plan.set_param_fails = true;

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("set param");
    assert_eq!(error, DivertError::Param(binding::param::QUEUE_LENGTH));

    let state = mock();
    let closes = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Close))
        .count();
    assert_eq!(closes, 1);
}

#[test]
fn systematic_recv_errors_close_the_handle() {
    let _serial = reset();
    mock().plan.fail_recv_forever = true;

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");

    for _ in 0..7 {
        assert_eq!(source.recv(), Err(DivertError::Recv));
        assert!(source.is_open(), "transient errors keep the handle");
    }
    assert_eq!(source.recv(), Err(DivertError::Recv));
    assert!(!source.is_open(), "systematic errors close the handle");
    assert!(source.recv().expect("closed source").is_none());

    let state = mock();
    let closes = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Close))
        .count();
    assert_eq!(closes, 1);
}

#[test]
fn synthetic_record_without_capture_is_still_sent() {
    let _serial = reset();
    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();

    let fake = PacketRecord::new(tcp_packet(443, b"fake"), adpi_model::PacketAddr::outbound());
    sink.send(&fake).expect("synthetic send");

    let state = mock();
    assert_eq!(sends(&state.events).len(), 1);
    assert_eq!(source.stats().sent, 1);
}
